#!/usr/bin/env bash
# check-cnode-ref-negative-compile.sh -- the pinned lookups must not yield a raw CNode*.
#
# Compiles src/test/cnode_ref_negative_compile.cpp once per arm with -fsyntax-only
# and the project's own compile flags and include paths:
#   - the POSITIVE arm must compile;
#   - each FORBIDDEN arm (GetNode / GetNodes()[0] / ConnectNode assigned to CNode*,
#     a copy of a CNodeRef, CPeerManager::GetNode assigned to CNode*, and -> or * on a temporary handle) must FAIL to compile, and the error the compiler
#     gives must be in the test file and name the expected reason: no conversion
#     (gcc "cannot convert", clang "cannot initialize" / "no viable conversion") or a
#     deleted copy. An unrelated error does not count.
# Exits non-zero unless all eight hold. Runs on a tree whose lookups still return a raw
# CNode* too, and fails there: that is the proof it can go red.
#
# Environment: CXX (default g++), INCLUDES (default: the Makefile's -I list),
# CXXFLAGS_NC (extra flags). The Makefile target passes its own CXX and INCLUDES.
set -u
cd "$(dirname "$0")/.."
TU=src/test/cnode_ref_negative_compile.cpp
CXX=${CXX:-g++}
INCLUDES=${INCLUDES:--I src -I depends/randomx/src -I depends/dilithium/ref -I depends/chiavdf/src -I depends/chiavdf/src/c_bindings -I depends/libzmq/include}
OUT=${NC_OUT:-$(mktemp -d)}
mkdir -p "$OUT"
fail=0

# compile_arm <arm> -> stderr in $OUT/<arm>.err, returns the compiler's exit code
compile_arm() {
    # shellcheck disable=SC2086
    "$CXX" -std=c++17 -fsyntax-only -DARM_"$1" ${CXXFLAGS_NC:-} $INCLUDES "$TU" > "$OUT/$1.err" 2>&1
}

compile_arm POSITIVE
if [ $? -eq 0 ]; then
    echo "  ok    POSITIVE      compiles (the handle used the allowed way)"
else
    echo "  FAIL  POSITIVE      does not compile: the check cannot tell a refusal from a broken build"
    sed -n 1,8p "$OUT/POSITIVE.err"
    fail=1
fi

# forbidden <arm> <what> <reason-regex>
forbidden() {
    local arm=$1 what=$2 re=$3
    compile_arm "$arm"
    if [ $? -eq 0 ]; then
        echo "  FAIL  $arm  $what COMPILES (a raw CNode* or a copy is allowed)"
        fail=1
    elif grep -E "cnode_ref_negative_compile\.cpp:[0-9]+:[0-9]+: error: .*($re)" "$OUT/$arm.err" > /dev/null; then
        echo "  ok    $arm  $what is refused ($(grep -oE "($re)" "$OUT/$arm.err" | head -1))"
    else
        echo "  FAIL  $arm  $what failed to compile for a different reason:"
        grep -m3 "error" "$OUT/$arm.err"
        fail=1
    fi
}
CONV='cannot convert.*CNodeRef|cannot initialize.*CNodeRef|no viable conversion.*CNodeRef'
forbidden GETNODE     "CNode* = GetNode()"       "$CONV"
forbidden GETNODES    "CNode* = GetNodes()[0]"   "$CONV"
forbidden CONNECTNODE "CNode* = ConnectNode()"   "$CONV"
forbidden COPY        "copy of a CNodeRef"       "deleted (function|constructor).*CNodeRef|CNodeRef.*deleted"
DELF='deleted function.*CNodeRef::operator(->|\*)|deleted operator .(->|\*).|attempt to use a deleted function'
forbidden TEMP_ARROW  "-> on a temporary handle"  "$DELF"
forbidden TEMP_STAR   "* on a temporary handle"   "$DELF"
forbidden PM_GETNODE  "CNode* = CPeerManager::GetNode()"  "$CONV"

if [ $fail -eq 0 ]; then
    echo "check-cnode-ref-negative-compile: OK (compiler: $CXX; logs: $OUT)"
else
    echo "check-cnode-ref-negative-compile: FAILED (compiler: $CXX; logs: $OUT)"
fi
exit $fail
