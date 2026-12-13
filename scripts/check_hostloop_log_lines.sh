#!/usr/bin/env bash
# check_hostloop_log_lines.sh - the log lines the stall and reset paths print (HOSTLOOP A-04, A-05).
#
# Every log statement of those paths carries the marker comment `// HOSTLOOP-LOG` on the line above it. For each
# marked statement (from the marker to the first line holding a `;` outside a string literal):
#   - ASCII only: no byte above 0x7F in the statement;
#   - a number token: it prints at least one value (a `<<` followed by something other than a string literal or
#     std::endl, or a printf conversion such as %d), so a line always says how big the thing it reports is.
#     In src/node/startup_rejudge.cpp ONLY, std::to_string( or GetHex() also counts (its lines are built by +);
#     in every other file the old rule stands;
#   - never verbose-gated: no `g_verbose` in the statement or in the four lines above the marker (A-04: these
#     lines print on a default run).
# Each file also keeps at least its expected number of marked statements, so removing a marker cannot pass.
#
#   scripts/check_hostloop_log_lines.sh --self-test   each rule fires on a doctored fixture
#   scripts/check_hostloop_log_lines.sh               live tree
set -u
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIVE_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
FAILS=0

# <file> <minimum number of marked statements>
FILES_AND_MINIMUMS="src/node/ibd_coordinator.cpp:11 src/net/headers_manager.cpp:2 src/node/parent_walk_log.h:2 src/node/startup_rejudge.cpp:17"
# <file> <minimum number of calls to the parent-walk limiter> (HOSTLOOP C6: one per place that asks for a parent by hash)
CALL_MINIMUMS="src/node/block_processing.cpp:2 src/node/ibd_coordinator.cpp:1"

# Prints one FAIL line per violation, and "COUNT n" last.
scan_file() {
    LC_ALL=C perl -e '
        my ($path) = @ARGV;
        open(my $fh, "<", $path) or do { print "FAIL: cannot read $path\n"; print "COUNT 0\n"; exit 0; };
        my @lines = <$fh>;
        close $fh;
        my $count = 0;
        for (my $i = 0; $i < @lines; $i++) {
            next unless $lines[$i] =~ /\/\/ HOSTLOOP-LOG/;
            $count++;
            my $stmt = "";
            my $j = $i + 1;
            for (; $j < @lines; $j++) {
                $stmt .= $lines[$j];
                my $bare = $lines[$j];
                $bare =~ s/"(?:[^"\\]|\\.)*"//g;   # a ; inside a string literal does not end the statement
                $bare =~ s/\x27(?:[^\x27\\]|\\.)*\x27//g;
                last if $bare =~ /;/;
            }
            my $at = $i + 1;
            print "FAIL: $path:$at non-ASCII byte in a HOSTLOOP log statement\n" if $stmt =~ /[^\x00-\x7F]/;
            my $has_number = 0;
            $has_number = 1 if $stmt =~ /%[0-9.]*(?:l|ll|z)?[diu]/;
            $has_number = 1 if $path =~ /src\/node\/startup_rejudge\.cpp$/ && $stmt =~ /std::to_string\(|GetHex\(\)/;
            while ($stmt =~ /<<\s*([^<;]*)/g) {
                my $rhs = $1;
                $rhs =~ s/^\s+//;
                next if $rhs =~ /^"/ || $rhs =~ /^std::endl/;
                $has_number = 1;
            }
            print "FAIL: $path:$at HOSTLOOP log statement prints no number\n" unless $has_number;
            my $ctx = "";
            for (my $k = ($i >= 4 ? $i - 4 : 0); $k < $i; $k++) { $ctx .= $lines[$k]; }
            print "FAIL: $path:$at HOSTLOOP log statement is verbose-gated\n" if ($ctx . $stmt) =~ /g_verbose/;
        }
        print "COUNT $count\n";
    ' "$1"
}

check_tree() {
    local root="$1" spec file min out count
    for spec in $FILES_AND_MINIMUMS; do
        file="${spec%%:*}"; min="${spec##*:}"
        out="$(scan_file "$root/$file")"
        count="$(printf '%s\n' "$out" | sed -n 's/^COUNT //p')"
        printf '%s\n' "$out" | grep '^FAIL' && FAILS=$((FAILS + $(printf '%s\n' "$out" | grep -c '^FAIL')))
        if [ "${count:-0}" -lt "$min" ]; then
            echo "FAIL: $file has ${count:-0} marked HOSTLOOP log statements, expected at least $min"
            FAILS=$((FAILS + 1))
        fi
    done
    local cspec cfile cmin ccount
    for cspec in $CALL_MINIMUMS; do
        cfile="${cspec%%:*}"; cmin="${cspec##*:}"
        ccount="$(grep -c "ParentWalkLogger()[.]Note(" "$root/$cfile" 2>/dev/null)"
        if [ "${ccount:-0}" -lt "$cmin" ]; then
            echo "FAIL: $cfile has ${ccount:-0} parent-walk limiter calls, expected at least $cmin"
            FAILS=$((FAILS + 1))
        fi
    done
}

if [ "${1:-}" = "--self-test" ]; then
    T="$(mktemp -d)"
    trap 'rm -rf "$T"' EXIT
    mk() {  # <name> <statement body lines...> : a one-file tree whose only marked statement is the body
        mkdir -p "$T/$1/src/node" "$T/$1/src/net"
        printf '%s\n' "$2" > "$T/$1/src/node/ibd_coordinator.cpp"
        : > "$T/$1/src/net/headers_manager.cpp"
    }
    GOOD='    // HOSTLOOP-LOG
    std::cout << "[IBD] stall: reason=" << name << " height=" << h << std::endl;'
    expect_fail() {  # <name> <needle>
        local out
        FAILS=0
        FILES_AND_MINIMUMS="src/node/ibd_coordinator.cpp:1"; CALL_MINIMUMS=""
        check_tree "$T/$1" > "$T/$1.out" 2>&1
        out="$(cat "$T/$1.out")"
        if [ "$FAILS" -eq 0 ] || ! printf '%s' "$out" | grep -q -- "$2"; then
            echo "SELF-TEST FAIL: fixture $1 did not trip '$2' (FAILS=$FAILS, output: $out)"
            SELF_FAILS=$((SELF_FAILS + 1))
        fi
    }
    SELF_FAILS=0
    mk good "$GOOD"
    FAILS=0; FILES_AND_MINIMUMS="src/node/ibd_coordinator.cpp:1"; CALL_MINIMUMS=""; check_tree "$T/good" > "$T/good.out" 2>&1
    if [ "$FAILS" -ne 0 ]; then echo "SELF-TEST FAIL: the good fixture was flagged: $(cat "$T/good.out")"; SELF_FAILS=$((SELF_FAILS + 1)); fi
    mk nonascii '    // HOSTLOOP-LOG
    std::cout << "[IBD] stall \xe2\x80\x94 height=" << h << std::endl;'
    printf '    // HOSTLOOP-LOG\n    std::cout << "[IBD] stall \xe2\x80\x94 height=" << h << std::endl;\n' > "$T/nonascii/src/node/ibd_coordinator.cpp"
    expect_fail nonascii "non-ASCII"
    mk nonumber '    // HOSTLOOP-LOG
    std::cout << "[IBD] something went wrong" << std::endl;'
    expect_fail nonumber "prints no number"
    mk gated '    if (g_verbose.load(std::memory_order_relaxed))
    // HOSTLOOP-LOG
    std::cout << "[IBD] stall: height=" << h << std::endl;'
    expect_fail gated "verbose-gated"
    mk nomarker '    std::cout << "[IBD] stall: height=" << h << std::endl;'
    expect_fail nomarker "expected at least 1"
    # A limiter call removed from a parent-walk place: the call count falls below its minimum.
    mk nocalls "$GOOD"
    FAILS=0; FILES_AND_MINIMUMS="src/node/ibd_coordinator.cpp:1"; CALL_MINIMUMS="src/node/ibd_coordinator.cpp:1"
    check_tree "$T/nocalls" > "$T/nocalls.out" 2>&1
    if [ "$FAILS" -eq 0 ] || ! grep -q "parent-walk limiter calls" "$T/nocalls.out"; then
        echo "SELF-TEST FAIL: fixture nocalls did not trip the call-count rule (FAILS=$FAILS)"
        SELF_FAILS=$((SELF_FAILS + 1))
    fi
    mk withcall "$GOOD
    ParentWalkLogger().Note(site, 1, h, 2);"
    FAILS=0; FILES_AND_MINIMUMS="src/node/ibd_coordinator.cpp:1"; CALL_MINIMUMS="src/node/ibd_coordinator.cpp:1"
    check_tree "$T/withcall" > "$T/withcall.out" 2>&1
    if [ "$FAILS" -ne 0 ]; then echo "SELF-TEST FAIL: the fixture with a call was flagged: $(cat "$T/withcall.out")"; SELF_FAILS=$((SELF_FAILS + 1)); fi
    # The startup step's file (HOSTLOOP-LOG on every Say/Critical call; a number is a to_string or a GetHex). A missing
    # marker, a verbose gate and a line with no number are each caught there too.
    mkr() {  # <name> <body> : a tree whose startup_rejudge.cpp holds the body
        mkdir -p "$T/$1/src/node"
        printf '%s\n' "$2" > "$T/$1/src/node/startup_rejudge.cpp"
    }
    rej_check() {  # <name> <needle or empty for must-pass>
        FAILS=0; FILES_AND_MINIMUMS="src/node/startup_rejudge.cpp:1"; CALL_MINIMUMS=""
        check_tree "$T/$1" > "$T/$1.out" 2>&1
        if [ -z "$2" ]; then
            if [ "$FAILS" -ne 0 ]; then echo "SELF-TEST FAIL: the startup_rejudge good fixture was flagged: $(cat "$T/$1.out")"; SELF_FAILS=$((SELF_FAILS + 1)); fi
        elif [ "$FAILS" -eq 0 ] || ! grep -q -- "$2" "$T/$1.out"; then
            echo "SELF-TEST FAIL: startup_rejudge fixture $1 did not trip '$2' (FAILS=$FAILS, output: $(cat "$T/$1.out"))"
            SELF_FAILS=$((SELF_FAILS + 1))
        fi
    }
    mkr rej_good '    // HOSTLOOP-LOG
    Say("block " + h.GetHex() + " left-stamped (depth " + std::to_string(d) + ")");'
    rej_check rej_good ""
    mkr rej_nomarker '    Say("block " + h.GetHex() + " left-stamped (depth " + std::to_string(d) + ")");'
    rej_check rej_nomarker "expected at least 1"
    mkr rej_nonumber '    // HOSTLOOP-LOG
    Say("the step went wrong");'
    rej_check rej_nonumber "prints no number"
    mkr rej_gated '    if (g_verbose.load(std::memory_order_relaxed))
    // HOSTLOOP-LOG
    Say("block " + h.GetHex() + " left-stamped");'
    rej_check rej_gated "verbose-gated"
    # Scope of the to_string / GetHex number token: another file does not get it (a +-built line with no <<, no %d fails).
    mk plus_only '    // HOSTLOOP-LOG
    Say("block " + h.GetHex() + " left-stamped");'
    expect_fail plus_only "prints no number"
    mk plus_tostring '    // HOSTLOOP-LOG
    Say("block left-stamped " + std::to_string(d));'
    expect_fail plus_tostring "prints no number"
    # A ; inside a string literal does not end the statement: the continuation line is scanned.
    mk semi_nonascii '    // HOSTLOOP-LOG'
    printf '    // HOSTLOOP-LOG\n    std::cout << "stall; reason" << h\n        << "\xe2\x80\x94" << std::endl;\n' > "$T/semi_nonascii/src/node/ibd_coordinator.cpp"
    expect_fail semi_nonascii "non-ASCII"
    mk semi_good '    // HOSTLOOP-LOG
    std::cout << "stall; reason"
        << " height=" << h << std::endl;'
    FAILS=0; FILES_AND_MINIMUMS="src/node/ibd_coordinator.cpp:1"; CALL_MINIMUMS=""; check_tree "$T/semi_good" > "$T/semi_good.out" 2>&1
    if [ "$FAILS" -ne 0 ]; then echo "SELF-TEST FAIL: the semicolon-literal good fixture was flagged: $(cat "$T/semi_good.out")"; SELF_FAILS=$((SELF_FAILS + 1)); fi
    mkr rej_semi_nonascii '    // HOSTLOOP-LOG'
    printf '    // HOSTLOOP-LOG\n    Say("block " + h.GetHex() + " stays; kept"\n        " \xe2\x80\x94 end");\n' > "$T/rej_semi_nonascii/src/node/startup_rejudge.cpp"
    rej_check rej_semi_nonascii "non-ASCII"
    mkr rej_semi_good '    // HOSTLOOP-LOG
    Say("block " + h.GetHex() + " stays; kept"
        " (height " + std::to_string(n) + ")");'
    rej_check rej_semi_good ""
    if [ "$SELF_FAILS" -ne 0 ]; then exit 1; fi
    echo "check_hostloop_log_lines: self-test OK"
    exit 0
fi

check_tree "$LIVE_ROOT"
if [ "$FAILS" -ne 0 ]; then
    echo "check_hostloop_log_lines: $FAILS failure(s)"
    exit 1
fi
echo "check_hostloop_log_lines: OK"
