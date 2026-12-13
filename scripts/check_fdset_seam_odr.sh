#!/usr/bin/env bash
# check_fdset_seam_odr.sh -- link-time ODR completeness control for the fdset test seam.
#
# Every first-party object in a link whose dependency file names net/connman.h MUST be an
# *_fdsettest.o. A missing .d is UNMEASURED and fails too. Third-party objects (depends/,
# chiavdf) are exempt: they are compiled without -MMD and cannot include a src/ header.
#
# This was a multi-line define in the Makefile. Expanded with the full object list it is
# about 8.8 KB on one command line, and mingw32-make hands a command that long to sh
# truncated (`syntax error: unexpected end of file from 'for' command`), so the Windows
# release builds failed in the test_dilithion recipe. The loop lives here instead; the
# Makefile writes the object list to a file and passes only the file name.
#
# The list was first written with $(file ...), which GNU make 3.81 (the make on the macOS
# release runners) does not have: there it expands to nothing, no list was written, and
# every macOS release job stopped at this script's usage line. The Makefile now writes the
# list with short `printf >>` recipe lines (FDSET_ODR_SLICE) and passes the number of
# objects it meant to write, so a missing, empty or short list fails here instead of
# checking fewer objects than the link has.
#
# Usage: check_fdset_seam_odr.sh <objects-file> <expected-count> [red-prefix] [reset-suffix]
#        check_fdset_seam_odr.sh --self-test
# Exit: 0 clean; 1 a connman.h includer lacks the seam macro or has no .d;
#       2 usage, or the list is missing, empty, or does not hold <expected-count> objects.
# Uses nothing newer than bash 3.2 (the macOS runners' /bin/bash).

check_list() {  # $@ = object paths; prints the offenders, one per line
    local o d
    for o in "$@"; do
        d="${o%.o}.d"
        [ -f "$d" ] || { echo "$o(no-.d)"; continue; }
        case "$o" in *_fdsettest.o) continue;; esac
        grep -q 'net/connman\.h' "$d" && echo "$o"
    done
}

check_file() {  # $1 list file, $2 expected count, $3 red, $4 reset; returns the exit code
    local list="$1" want="$2" red="$3" reset="$4" n bad
    case "$want" in
        ''|*[!0-9]*) echo "usage: $0 <objects-file> <expected-count> [red] [reset] | --self-test"; return 2;;
    esac
    [ -f "$list" ] || { echo "${red}FDSET seam ODR check FAILED - object list $list was not written${reset}"; return 2; }
    n=$(wc -w < "$list" | tr -d ' ')
    if [ "$want" -eq 0 ] || [ "$n" -ne "$want" ]; then
        echo "${red}FDSET seam ODR check FAILED - object list $list holds $n objects, the link has $want${reset}"
        echo "If the link has more objects than FDSET_SEAM_ODR_CHECK's slices hold, add a FDSET_ODR_SLICE line in the Makefile."
        return 2
    fi
    bad=$(check_list $(cat "$list") | tr '\n' ' ')
    bad=" ${bad% }"
    if [ -n "${bad// /}" ]; then
        printf '%b\n' "${red}FDSET seam ODR check FAILED - these link objects include net/connman.h WITHOUT the seam macro, or were unmeasured -${bad}${reset}"
        echo "Add their sources to FDSET_TEST_ACCESS_SOURCES."
        return 1
    fi
    return 0
}

if [ "$1" = "--self-test" ]; then
    t=$(mktemp -d) || exit 2
    trap 'rm -rf "$t"' EXIT
    : > "$t/ok.o"; : > "$t/ok.d"                                  # no connman.h
    : > "$t/seam_fdsettest.o"; echo 'net/connman.h' > "$t/seam_fdsettest.d"  # seam includer
    : > "$t/bad.o"; echo 'net/connman.h' > "$t/bad.d"             # includer without seam
    : > "$t/nod.o"                                                # unmeasured
    fails=0
    got=$(check_list "$t/ok.o" "$t/seam_fdsettest.o" "$t/bad.o" "$t/nod.o" | sed "s|$t/||" | sort | tr '\n' ' ')
    want="bad.o nod.o(no-.d) "
    [ "$got" = "$want" ] || { echo "check_fdset_seam_odr: SELF-TEST FAILED: got '$got' want '$want'"; fails=1; }
    # The list file as the Makefile writes it: several printf lines, blank lines from empty slices.
    printf '%s\n' "$t/ok.o" > "$t/clean.list"; printf '%s\n' >> "$t/clean.list"
    printf '%s\n' "$t/seam_fdsettest.o" >> "$t/clean.list"
    printf '%s\n' "$t/ok.o" "$t/bad.o" > "$t/bad.list"
    : > "$t/empty.list"
    expect() {  # <want-rc> <label> <args...>
        local w="$1" l="$2" rc; shift 2
        check_file "$@" > /dev/null; rc=$?
        [ "$rc" = "$w" ] || { echo "check_fdset_seam_odr: SELF-TEST FAILED: $l returned $rc, want $w"; fails=1; }
    }
    expect 0 "clean list, count right"        "$t/clean.list" 2
    expect 1 "offender, count right"          "$t/bad.list" 2
    expect 2 "short list"                     "$t/clean.list" 3
    expect 2 "list longer than the link"      "$t/clean.list" 1
    expect 2 "empty list, count 0"            "$t/empty.list" 0
    expect 2 "empty list, count 5"            "$t/empty.list" 5
    expect 2 "missing list"                   "$t/missing.list" 2
    expect 2 "no count"                       "$t/clean.list" ""
    expect 2 "non-numeric count"              "$t/clean.list" "2x"
    [ "$fails" = 0 ] && { echo "check_fdset_seam_odr: self-test OK"; exit 0; }
    exit 1
fi

check_file "$1" "$2" "$3" "$4"
exit $?
