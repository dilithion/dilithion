#!/usr/bin/env bash
# ==============================================================================
# check_makefile_make381.sh -- the Makefile must use nothing newer than GNU make 3.81.
# ==============================================================================
#
# Why: the macOS release runners build with Apple's /usr/bin/make, which is GNU make
# 3.81. A newer function there is not an error: make 3.81 reads `$(file >x,text)` as a
# reference to a variable with an odd name and expands it to nothing. The v4.6.0
# release dry run 3 lost every macOS job that way: the fdset seam check's object list
# was written with $(file ...), so no list existed and the check stopped at its usage
# line (`make: *** [test_dilithion] Error 2`). Linux CI (make 4.x) and the Windows
# builds (mingw32-make 4.x) cannot show this, so this guard reads the Makefile text.
#
# Feature list: the GNU make NEWS file, version headings 3.82 (28 Jul 2010), 4.0
# (09 Oct 2013), 4.1 (05 Oct 2014), 4.2 (22 May 2016), 4.3 (19 Jan 2020), 4.4
# (31 Oct 2022) and the development notes 4.4.90 (26 Feb 2023), from
# https://cgit.git.savannah.gnu.org/cgit/make.git/plain/NEWS (read on 19 Nov 2026
# through the mirror https://raw.githubusercontent.com/mirror/make/master/NEWS), and
# the GNU make manual (https://www.gnu.org/software/make/manual/) for the names the
# NEWS file leaves out: the `load` directive and the `guile` function (NEWS 4.0:
# "Loadable objects", "GNU Guile integration"), and `:::=` (manual, "Immediately
# Expanded Variable Assignment"; GNU make 4.4). Every makefile-syntax item there is
# below, plus make options set through MAKEFLAGS inside a makefile. Behaviour changes
# with no syntax of their own (pattern-rule search order in 3.82, for one) cannot be
# found by reading and are not checked.
#
# Scope: functions and variables are expanded in recipes too, so they are looked for
# on every line that is not a comment. Directives, special targets and assignment
# operators are read only outside recipes, so they are looked for on lines that do
# not start with a TAB. Lines whose first non-blank character is `#` are skipped,
# except TAB-led ones (inside a rule those are recipe lines, and make expands them).
#
# Allow-list (ALLOW below): a hit may be listed only if make 3.81 never expands it in
# a job the macOS release workflows run (build-macos.yml, build-dilv-macos.yml:
# `make clean`, the default goal, `make dilv-node check-wallet-balance`, `make
# test_dilithion`, `make check-no-test-hooks`), with the reason. Directives and
# operators are parsed on EVERY run, whatever the goal, so they can never be listed:
# an entry does not clear a hit of the `rule` scope. An entry that matches nothing
# fails the guard, so the list cannot go stale.
#
# Usage:
#   scripts/check_makefile_make381.sh [makefile]   check a makefile (default: the repo Makefile)
#   scripts/check_makefile_make381.sh --self-test  prove the checker bites on a planted file
# Exit: 0 clean, 1 a feature newer than 3.81 (named on stdout) or a stale allow entry, 2 usage.
# Uses nothing newer than bash 3.2 and POSIX grep -E (macOS ships bash 3.2).
TAB=$(printf '\t')

# id|first GNU make version|scope (any / rule)|grep -E pattern (the rest of the line)
FEATURES='
file-function|4.0 (read form 4.2)|any|\$[({]file[[:space:]]
guile-function|4.0|any|\$[({]guile[[:space:]]
let-function|4.4|any|\$[({]let[[:space:]]
intcmp-function|4.4|any|\$[({]intcmp[[:space:]]
shellstatus-variable|4.2|any|\.SHELLSTATUS
make-host-variable|4.0|any|\$[({]MAKE_HOST[)}]|GNUMAKEFLAGS
make-term-variable|4.1|any|\$[({]MAKE_TERM(OUT|ERR)[)}]
recipeprefix-variable|3.82|any|\.RECIPEPREFIX
shellflags-variable|3.82|any|\.SHELLFLAGS
extra-prereqs-variable|4.3|any|\.EXTRA_PREREQS
warnings-variable|4.5 (4.4.90 notes)|any|\.WARNINGS
oneshell-target|3.82|rule|^[[:space:]]*\.ONESHELL[[:space:]]*:
notintermediate-target|4.4|rule|\.NOTINTERMEDIATE
wait-target|4.4|rule|(^|[[:space:]])\.WAIT([[:space:]]|$)
notparallel-prerequisites|4.4|rule|^[[:space:]]*\.NOTPARALLEL[[:space:]]*:[[:space:]]*[^[:space:]#;]
undefine-directive|3.82|rule|^[[:space:]]*((override|export)[[:space:]]+)*undefine([[:space:]]|$)
private-modifier|3.82|rule|(^|[[:space:]:;])private[[:space:]]+[^[:space:]=]+[[:space:]]*(:{1,3}=|[+?!]?=)
define-with-operator|3.82|rule|^[[:space:]]*((override|export|private)[[:space:]]+)*define[[:space:]]+[^[:space:]]+[[:space:]]*(:{1,3}=|[+?!]?=)[[:space:]]*$
shell-assignment|4.0|rule|^[[:space:]]*([^[:space:]#=:]+[[:space:]]*:[[:space:]]*)?((override|export|private)[[:space:]]+)*[^[:space:]#=:!?+]+[[:space:]]*!=
posix-simple-assignment|4.0|rule|(^|[^:])::=
immediate-assignment|4.4|rule|:::=
conditional-any-operator|4.5 (4.4.90 notes)|rule|\?(:{1,3}|!|\+)=
load-directive|4.0|rule|^[[:space:]]*-?load[[:space:]]+[^=]*$
grouped-targets|4.3|rule|^[^=#]*&:
target-specific-unexport|4.4|rule|^[^=#]*[^:]:[[:space:]]*unexport[[:space:]]
modifier-combination|3.82|rule|^[[:space:]]*(override|export|private)[[:space:]]+(override|export|private)[[:space:]]
export-define|3.82|rule|^[[:space:]]*export[[:space:]]+define([[:space:]]|$)
makeflags-new-option|3.82 to 4.4.90|any|MAKEFLAGS[[:space:]]*[:+?]*=.*(--eval|--output-sync|--trace|--shuffle|--jobserver-style|--no-silent|--print-targets|--warn([[:space:]=]|$)|(^|[[:space:]])-[EO])
'

# fixed substring of the hit line|reason. Empty today: the Makefile has no hit.
ALLOW='
'

# scan <makefile>: prints "<line>|<id>|<version>|<scope>|<text>" for every hit, allowed or not.
scan() {
    local mk="$1" id ver scope re
    while IFS='|' read -r id ver scope re; do
        [ -n "$id" ] || continue
        if [ "$scope" = rule ]; then
            grep -n -E -e "$re" "$mk" | grep -v -e "^[0-9]*:$TAB" | grep -v -E -e '^[0-9]+:[[:space:]]*#'
        else
            grep -n -E -e "$re" "$mk" | grep -v -E -e '^[0-9]+: *#'
        fi | while IFS= read -r hit; do
            printf '%s|%s|%s|%s|%s\n' "${hit%%:*}" "$id" "$ver" "$scope" "${hit#*:}"
        done
    done <<EOF
$FEATURES
EOF
}

# check <makefile> <allow-list text>: reports hits not allowed and allow entries unused.
check() {
    local mk="$1" allow="$2" hits line id ver scope text sub why bad=0 used
    [ -f "$mk" ] || { echo "check_makefile_make381: $mk not found"; return 2; }
    hits=$(scan "$mk" | sort -t'|' -k1,1n)
    while IFS='|' read -r line id ver scope text; do
        [ -n "$line" ] || continue
        used=0
        while IFS='|' read -r sub why; do
            [ -n "$sub" ] || continue
            [ "$scope" = rule ] && break   # parsed on every run: never allowed
            case "$text" in *"$sub"*) used=1; break;; esac
        done <<EOF
$allow
EOF
        [ "$used" = 1 ] && continue
        echo "$mk:$line: $id (GNU make $ver; the macOS runners have 3.81): $(printf '%s' "$text" | cut -c1-160)"
        bad=1
    done <<EOF
$hits
EOF
    while IFS='|' read -r sub why; do
        [ -n "$sub" ] || continue
        case "$hits" in
            *"$sub"*) ;;
            *) echo "check_makefile_make381: allow-list entry matches no hit, remove it: '$sub'"; bad=1;;
        esac
    done <<EOF
$allow
EOF
    return $bad
}

if [ "$1" = "--self-test" ]; then
    t=$(mktemp -d) || exit 2
    trap 'rm -rf "$t"' EXIT
    mk="$t/Makefile"
    {
        printf '%s\n' \
            'X := $(file >out,text)' \
            'Y := $(guile (+ 1 2))' \
            'Z = $(let a b,1 2,$(a))' \
            'W = $(intcmp 1,2,lt)' \
            'S := $(.SHELLSTATUS)' \
            'H := $(MAKE_HOST)' \
            'T := $(MAKE_TERMOUT)' \
            '.RECIPEPREFIX = >' \
            '.SHELLFLAGS := -ec' \
            '.EXTRA_PREREQS := tool' \
            '.WARNINGS = all' \
            '.ONESHELL:' \
            '.NOTINTERMEDIATE: foo.o' \
            'all: a .WAIT b' \
            '.NOTPARALLEL: a' \
            'undefine X' \
            'define V :=' \
            'endef' \
            'private P = 1' \
            'R != echo hi' \
            'U ::= 1' \
            'U2 :::= 1' \
            'C ?:= 1' \
            'load mod.so' \
            'a b &: c' \
            't2: unexport E' \
            'export override O = 1' \
            'export define EV' \
            'endef' \
            'MAKEFLAGS += --output-sync=target' \
            'r:'
        printf '\t%s\n' '@echo $(file >x,y)'
        # Lines that must NOT be reported: comments, 3.81 features, shell text in recipes.
        printf '%s\n' \
            '# $(file >x,y) .ONESHELL: undefine X  R != y  U ::= 1' \
            '  # indented comment $(guile x)' \
            'A := $(lastword a b) $(or $(x),y) $(abspath .) $(filter file%,$(G))' \
            'C2 ?= 1' \
            'D += 2' \
            'ifneq ($(A),b)' \
            'else ifeq ($(A),c)' \
            'endif' \
            'define PLAIN' \
            'body' \
            'endef' \
            'override define OV' \
            'endef' \
            'export PATH := $(PATH):/x' \
            'override F := -fwrapv' \
            'MAKEFLAGS += --no-print-directory --warn-undefined-variables' \
            'profile_private := 1' \
            'I := $(info .WAITING)' \
            'K := a&b' \
            't3:: p' \
            '.NOTPARALLEL:'
        printf '\t%s\n' '[ "$$a" != "b" ] && echo private ::= x'
    } > "$mk"
    want='1:file-function 2:guile-function 3:let-function 4:intcmp-function 5:shellstatus-variable 6:make-host-variable 7:make-term-variable 8:recipeprefix-variable 9:shellflags-variable 10:extra-prereqs-variable 11:warnings-variable 12:oneshell-target 13:notintermediate-target 14:wait-target 15:notparallel-prerequisites 16:undefine-directive 17:define-with-operator 19:private-modifier 20:shell-assignment 21:posix-simple-assignment 22:immediate-assignment 23:conditional-any-operator 24:load-directive 25:grouped-targets 26:target-specific-unexport 27:modifier-combination 28:export-define 30:makeflags-new-option 32:file-function '
    got=$(scan "$mk" | cut -d'|' -f1,2 | tr '|' ':' | sort -t: -k1,1n -k2 | tr '\n' ' ')
    fails=0
    [ "$got" = "$want" ] || { echo "check_makefile_make381: SELF-TEST FAILED (scan)"; echo " got:  $got"; echo " want: $want"; fails=1; }
    # Every feature id is exercised by the fixture.
    for id in $(printf '%s\n' "$FEATURES" | cut -d'|' -f1); do
        case " $want" in *":$id "*) ;; *) echo "check_makefile_make381: SELF-TEST FAILED: no fixture line for $id"; fails=1;; esac
    done
    # The verdict: hits fail; an allow entry clears exactly its line; a stale entry fails.
    printf '%s\n' 'A := $(lastword a b)' 'r:' > "$t/clean.mk"
    printf '\t%s\n' '@echo ok' >> "$t/clean.mk"
    check "$t/clean.mk" "" > /dev/null || { echo "check_makefile_make381: SELF-TEST FAILED: clean file reported"; fails=1; }
    check "$mk" "" > /dev/null && { echo "check_makefile_make381: SELF-TEST FAILED: planted file passed"; fails=1; }
    printf '%s\n' 'r:' > "$t/allowed.mk"
    printf '\t%s\n' '@echo $(file >x,y)' >> "$t/allowed.mk"
    check "$t/allowed.mk" '@echo $(file >x,y)|fixture' > /dev/null || { echo "check_makefile_make381: SELF-TEST FAILED: allow entry did not clear its line"; fails=1; }
    printf '%s\n' 'R != echo hi' > "$t/directive.mk"
    check "$t/directive.mk" 'R != echo hi|fixture' > /dev/null && { echo "check_makefile_make381: SELF-TEST FAILED: allow entry cleared an operator (parsed on every run)"; fails=1; }
    check "$t/clean.mk" 'no such line|fixture' > /dev/null && { echo "check_makefile_make381: SELF-TEST FAILED: stale allow entry passed"; fails=1; }
    check "$t/missing.mk" "" > /dev/null; [ $? = 2 ] || { echo "check_makefile_make381: SELF-TEST FAILED: missing file not rc 2"; fails=1; }
    [ "$fails" = 0 ] && { echo "check_makefile_make381: self-test OK"; exit 0; }
    exit 1
fi

[ $# -le 1 ] || { echo "usage: $0 [makefile] | --self-test"; exit 2; }
check "${1:-$(dirname "$0")/../Makefile}" "$ALLOW"; rc=$?
[ "$rc" = 0 ] && echo "check_makefile_make381: OK (nothing newer than GNU make 3.81)"
exit $rc
