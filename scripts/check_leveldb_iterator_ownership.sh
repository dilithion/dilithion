#!/usr/bin/env bash
# ==============================================================================
# check_leveldb_iterator_ownership.sh -- a leveldb iterator is OWNED, never held
# by a raw pointer that is released by hand.
# ==============================================================================
#
# WHY THIS EXISTS. CUTXOSet::ForEach held its iterator in a raw
# `leveldb::Iterator*` and called `delete it` on the normal ends of the scan. A
# callback that throws skipped the delete, the iterator outlived the scan, and
# closing the database later destroyed a leveldb::DB with a live iterator, which
# leveldb asserts against (~VersionSet, SIGABRT) in a build that keeps its
# assertions. The distribution package CI installs keeps them; the MSYS2 package
# does not, so every Windows run was green over the leak.
#
# A unit test can only see that on a platform whose leveldb asserts. This guard
# sees it on every platform, because it reads the source: every statement that
# calls NewIterator( must hand the result straight to an owner (std::unique_ptr
# or .reset(). A raw `Iterator* it = db->NewIterator(...)`, an `auto it = ...`,
# or a bare assignment is a failure, wherever it appears under src/.
#
# SCOPE. All of src/ (production, tools and tests): the rule has no exceptions
# because the only raw uses left were a command-line tool and one scan helper,
# and a rule with a list of exempt files is the rule that rots.
#
# LIMITS, stated: statements are split on `;`, comments are stripped by a
# line-comment and block-comment pass, and a NewIterator( inside a string
# literal would be seen (none exists). If src/ has no NewIterator( call at all
# the guard FAILS rather than passing, because that means it can no longer find
# what it certifies.
#
# Usage:   scripts/check_leveldb_iterator_ownership.sh [--self-test] [src-dir]

set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

# Prints one line per offending statement: "<file>: <statement>". Exit 0 always;
# the caller counts lines. $1 = file.
offences_in() {
    awk '
        BEGIN { stmt = ""; incomment = 0; last = "" }
        {
            line = $0
            # block comments (may span lines)
            while (1) {
                if (incomment) {
                    i = index(line, "*/")
                    if (i == 0) { line = ""; break }
                    line = substr(line, i + 2); incomment = 0
                } else {
                    i = index(line, "/*")
                    if (i == 0) break
                    rest = substr(line, i + 2)
                    j = index(rest, "*/")
                    if (j == 0) { line = substr(line, 1, i - 1); incomment = 1; break }
                    line = substr(line, 1, i - 1) " " substr(rest, j + 2)
                }
            }
            sub(/\/\/.*/, "", line)
            # split on ; } and a body-opening { so a statement is one unit (portable awk: no
            # gawk-only split()). The text after the last delimiter carries
            # over to the next line.
            len = length(line)
            for (k = 1; k <= len; k++) {
                ch = substr(line, k, 1)
                # A "{" ends a statement only after ")" (a function or control
                # body); after an identifier or ">" it is a brace-initialiser,
                # std::unique_ptr<X> it{db->NewIterator()}, and the owner is
                # part of the same statement.
                if (ch == ";" || ch == "}" || (ch == "{" && last == ")")) {
                    check(stmt); stmt = ""; last = ""
                } else {
                    stmt = stmt ch
                    if (ch != " " && ch != "	") last = ch
                }
            }
            stmt = stmt " "
        }
        function check(s) {
            if (s ~ /NewIterator[ \t]*\(/ && s !~ /unique_ptr/ && s !~ /\.reset[ \t]*\(/ && s !~ /make_unique/) {
                gsub(/[ \t]+/, " ", s)
                print FILENAME ": " s
            }
        }
    ' "$1"
}

scan_dir() {   # $1 = dir. Echoes offences. Returns 2 if no NewIterator( call exists.
    local dir="$1" files f
    # ONE grep pass finds the files that mention the call at all; the awk pass
    # (the slow part) then parses only those.
    files="$(grep -rlE 'NewIterator[[:space:]]*\(' "$dir" \
        --include='*.cpp' --include='*.h' --include='*.cc' --include='*.hpp' 2>/dev/null | sort)"
    if [ -z "$files" ]; then
        echo "  NO NewIterator( call found under $dir -- the guard cannot certify what it cannot find"
        return 2
    fi
    for f in $files; do
        offences_in "$f"
    done
    return 0
}

run_live() {
    local dir="${1:-$ROOT/src}" out rc
    out="$(scan_dir "$dir")"; rc=$?
    if [ "$rc" -eq 2 ] || [ -n "$out" ]; then
        echo "FAIL: a leveldb iterator is not owned by a smart pointer:"
        printf '%s\n' "$out" | sed 's/^/  /'
        echo "  Own it: std::unique_ptr<leveldb::Iterator> it(db->NewIterator(...));"
        return 1
    fi
    echo "OK: every NewIterator( under $dir is handed to an owner"
    return 0
}

self_test() {
    local d fails=0 out
    d="$(mktemp -d)"
    trap 'rm -rf "$d"' RETURN
    mkdir -p "$d/good" "$d/bad_raw" "$d/bad_auto" "$d/bad_split" "$d/bad_assign" "$d/none" "$d/good_comment"

    cat > "$d/good/a.cpp" <<'EOF'
void f() {
    std::unique_ptr<leveldb::Iterator> it(db->NewIterator(leveldb::ReadOptions()));
    std::unique_ptr<leveldb::Iterator> it2(
        db_->NewIterator(leveldb::ReadOptions()));
    holder.reset(db->NewIterator(leveldb::ReadOptions()));
    std::unique_ptr<leveldb::Iterator> it3{db->NewIterator(leveldb::ReadOptions())};
}
EOF
    cat > "$d/good_comment/a.cpp" <<'EOF'
// a raw leveldb::Iterator* it = db->NewIterator(x); is what this file used to do
/* leveldb::Iterator* it = db->NewIterator(x);
   spanning lines */
void f() { std::unique_ptr<leveldb::Iterator> it(db->NewIterator(o)); }
EOF
    cat > "$d/bad_raw/a.cpp" <<'EOF'
void f() {
    leveldb::Iterator* it = db->NewIterator(leveldb::ReadOptions());
    delete it;
}
EOF
    cat > "$d/bad_auto/a.cpp" <<'EOF'
void f() { auto* it = db->NewIterator(leveldb::ReadOptions()); delete it; }
EOF
    cat > "$d/bad_split/a.cpp" <<'EOF'
void f() {
    leveldb::Iterator* it =
        db->NewIterator(leveldb::ReadOptions());
    delete it;
}
EOF
    cat > "$d/bad_assign/a.h" <<'EOF'
template<class C> void f(C cb) {
    it = db->NewIterator(leveldb::ReadOptions());
}
EOF
    cat > "$d/none/a.cpp" <<'EOF'
void f() {}
EOF

    expect_ok()   { out="$(run_live "$1" 2>&1)"; if [ $? -ne 0 ]; then echo "  SELF-TEST FAIL: $2 should pass"; printf '%s\n' "$out" | sed 's/^/    /'; fails=$((fails+1)); fi; }
    expect_fail() { out="$(run_live "$1" 2>&1)"; if [ $? -eq 0 ]; then echo "  SELF-TEST FAIL: $2 should FAIL"; fails=$((fails+1)); fi; }

    expect_ok   "$d/good"         "owned iterators (one split over two lines, one via reset)"
    expect_ok   "$d/good_comment" "raw form only inside comments"
    expect_fail "$d/bad_raw"      "raw Iterator* declaration"
    expect_fail "$d/bad_auto"     "auto* declaration"
    expect_fail "$d/bad_split"    "raw declaration split over two lines"
    expect_fail "$d/bad_assign"   "bare assignment to a member"
    expect_fail "$d/none"         "no NewIterator( at all (guard cannot find its subject)"

    if [ "$fails" -ne 0 ]; then
        echo "SELF-TEST: $fails fixture(s) not judged as wanted"
        return 1
    fi
    echo "SELF-TEST: 7 fixtures judged as wanted (2 clean, 5 must-fail)"
    return 0
}

case "${1:-}" in
    --self-test) self_test; exit $? ;;
    *)           run_live "${1:-}"; exit $? ;;
esac
