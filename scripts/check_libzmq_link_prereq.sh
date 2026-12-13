#!/usr/bin/env bash
# ==============================================================================
# check_libzmq_link_prereq.sh -- every Makefile rule that links $(LIBS) (which
# carries -lzmq) must have the vendored static libzmq as an order-only
# prerequisite (`| libzmq`).
# ==============================================================================
#
# Why: under `make -j4` from a clean tree, a binary whose rule links $(LIBS) but
# does not depend on libzmq can reach its link step before libzmq.a exists and
# stop with "ld: cannot find -lzmq". The v4.6.0 Windows release dry run hit this
# on genesis_gen and check-wallet-balance. The suite binaries get the
# prerequisite from the roster rule `$(TEST_SUITES_ALL): | libzmq`; the tool
# binaries have to carry it on their own rule.
#
# Method: read make's own rule database (`make -pnq`), so the check sees the
# EXPANDED prerequisite lists (roster rule included) and each rule's recipe.
# A target is reported when its recipe mentions $(LIBS) or -lzmq and its
# prerequisite list has no `libzmq` after the `|`.
#
# Usage:
#   scripts/check_libzmq_link_prereq.sh              check the real Makefile
#   scripts/check_libzmq_link_prereq.sh --self-test  prove the checker bites on
#                                                    a planted rule database
# Exit: 0 clean, 1 a rule is missing the prerequisite (named on stdout), 2 usage.
cd "$(dirname "$0")/.." || exit 2

# Reads a make -p database on stdin, prints one line per offending target.
scan_db() {
    awk '
        /^[^#\t. ][^=]*:[^=]/ && !/^[A-Za-z_]+ *[:+?]?=/ {
            # a rule header: "target: prereqs | order-only"
            split($0, h, ":")
            tgt = h[1]
            line = $0
            sub(/^[^:]*:/, "", line)
            has = 0
            if (index(line, "|") > 0) {
                oo = substr(line, index(line, "|") + 1)
                n = split(oo, w, /[ \t]+/)
                for (i = 1; i <= n; i++) if (w[i] == "libzmq") has = 1
            }
            cur = tgt; cur_has = has; reported[cur] = reported[cur]
            next
        }
        /^\t/ {
            if (cur != "" && !cur_has && ($0 ~ /\$\(LIBS\)/ || $0 ~ /-lzmq/) && !(cur in seen)) {
                seen[cur] = 1; print cur
            }
            next
        }
        /^$/ { cur = "" }
    '
}

if [ "$1" = "--self-test" ]; then
    rc=0
    # Planted database: bad_tool links LIBS with no libzmq; good_tool has it;
    # lib_only_tool does not link LIBS at all; direct_tool links -lzmq directly.
    planted=$(printf '%s\n' \
        'bad_tool: a.o b.o' \
        '#  recipe to execute (from '"'"'Makefile'"'"', line 1):' \
        $'\t@$(CXX) -o $@ $^ $(LDFLAGS) $(LIBS)' \
        '' \
        'good_tool: a.o b.o | libzmq' \
        '#  recipe to execute (from '"'"'Makefile'"'"', line 2):' \
        $'\t@$(CXX) -o $@ $^ $(LDFLAGS) $(LIBS)' \
        '' \
        'lib_only_tool: a.o' \
        '#  recipe to execute (from '"'"'Makefile'"'"', line 3):' \
        $'\t@$(CXX) -o $@ $^' \
        '' \
        'direct_tool: a.o | other' \
        '#  recipe to execute (from '"'"'Makefile'"'"', line 4):' \
        $'\t@$(CXX) -o $@ $^ -lzmq' \
        '')
    got=$(printf '%s\n' "$planted" | scan_db | sort | tr '\n' ' ')
    want="bad_tool direct_tool "
    if [ "$got" = "$want" ]; then
        echo "check_libzmq_link_prereq: self-test OK (flags bad_tool, direct_tool; passes good_tool, lib_only_tool)"
    else
        echo "check_libzmq_link_prereq: SELF-TEST FAILED: got '$got' want '$want'"
        rc=1
    fi
    exit $rc
fi
[ $# -eq 0 ] || { echo "usage: $0 [--self-test]"; exit 2; }

db=$(${MAKE:-make} -pnq all 2>/dev/null)
[ -n "$db" ] || { echo "check_libzmq_link_prereq: make produced no rule database"; exit 2; }
bad=$(printf '%s\n' "$db" | scan_db | sort)
if [ -n "$bad" ]; then
    echo "check_libzmq_link_prereq: these rules link \$(LIBS) (-lzmq) without '| libzmq':"
    printf '  %s\n' $bad
    echo "Add '| libzmq' to each rule (see dilithion-node)."
    exit 1
fi
echo "check_libzmq_link_prereq: OK"
exit 0
