#!/usr/bin/env bash
# ==============================================================================
# check_release_compile_flags.sh -- the release build must compile with the
# Makefile's optimisation and hardening flags.
# ==============================================================================
#
# The Makefile sets CXXFLAGS and CFLAGS with `?=`. A workflow that exports either
# variable REPLACES the default list, and the compile rules take their flags only
# from those variables. The macOS release workflows exported
# CXXFLAGS="-std=c++17 -I..." and CFLAGS="-I...", so every macOS package was
# compiled without -O2, -fstack-protector-strong and -D_FORTIFY_SOURCE=2.
#
# This prints (make -n, nothing is built) the compile line of one C++ object and
# one C object under the CURRENT environment and fails unless both carry the
# three flags. Run it in the same shell that exports the build flags, before the
# build. MAKE overrides the make program (mingw32-make on the Windows runners).
#
# Usage: check_release_compile_flags.sh            check the environment
#        check_release_compile_flags.sh --self-test
cd "$(dirname "$0")/.." || exit 2
REQUIRED="-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2"

# stdin: compile lines; $1 = label. Prints a verdict, returns 1 when a flag is missing.
check_line() {
    local label="$1" line="$2" f missing=""
    for f in $REQUIRED; do
        case " $line " in *" $f "*) ;; *) missing="$missing $f";; esac
    done
    if [ -n "$missing" ]; then echo "check_release_compile_flags: $label compile line is MISSING:$missing"; return 1; fi
    echo "check_release_compile_flags: $label compile line carries $REQUIRED"
}

if [ "$1" = "--self-test" ]; then
    rc=0
    check_line planted-bad "g++ -std=c++17 -Ifoo -c a.cpp -o a.o" >/dev/null && { echo "self-test FAILED: flagless line accepted"; rc=1; }
    check_line planted-good "g++ -std=c++17 -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Ifoo -c a.cpp" >/dev/null || { echo "self-test FAILED: good line rejected"; rc=1; }
    [ $rc -eq 0 ] && echo "check_release_compile_flags: self-test OK"
    exit $rc
fi

out=$(${MAKE:-make} -n -W src/consensus/chain.cpp -W depends/dilithium/ref/ntt.c \
        build/obj/consensus/chain.o depends/dilithium/ref/ntt.o 2>&1)
cxx=$(printf '%s\n' "$out" | grep -E '(g\+\+|clang\+\+|c\+\+).* -c .*chain\.cpp' | head -1)
cc=$(printf '%s\n' "$out" | grep -E ' -c .*ntt\.c' | grep -v 'chain\.cpp' | head -1)
echo "C++ line: $cxx"
echo "C   line: $cc"
rc=0
[ -n "$cxx" ] && check_line "C++" "$cxx" || { [ -z "$cxx" ] && echo "check_release_compile_flags: no C++ compile line found"; rc=1; }
[ -n "$cc" ] && check_line "C" "$cc" || { [ -z "$cc" ] && echo "check_release_compile_flags: no C compile line found"; rc=1; }
exit $rc
