#!/usr/bin/env bash
# ==============================================================================
# check_index_teardown_guard.sh — both node mains must release the optional
# indexes (txindex, coinstatsindex) on EVERY exit, before the main-locals their
# sync threads read are destroyed OR CLOSED.
# ==============================================================================
#
# External review (index teardown ordering). The indexes'
# sync threads read `blockchain` (CBlockchainDB) and `utxo_set` (CUTXOSet), both
# locals of main's try-scope, plus the global Dilithion::g_chainParams. The
# normal teardown releases the indexes first; the ~26 early `return`s after the
# first index start did not, so main's locals unwound under a running sync
# thread. The fix is ONE scope-exit guard (src/index/index_teardown.h) per main,
# and this script pins where it sits -- a unit test of the guard proves the
# guard, not that a main declares it in the right place (the recurring "nothing
# calls it" defect).
#
# WHAT IS PINNED, per main, with comments and string literals stripped:
#   1. `NodeIndexTeardownGuard <name>;` is declared EXACTLY ONCE, and the
#      declaration is a WHOLE STATEMENT ON ITS OWN LINE: nothing before it
#      (no `static`, no `if (...)`, no `{`), nothing after it. See RULE 1 below.
#   2. It is declared AFTER `CBlockchainDB blockchain;` and `CUTXOSet utxo_set;`
#      (so it is destroyed BEFORE them) and BEFORE the first
#      `g_tx_index = std::make_unique` / `g_coin_stats_index = std::make_unique`
#      (so it covers every exit after an index exists).
#   3. It is in the SAME SCOPE as `blockchain`: equal brace depth, and the depth
#      never drops below it in between. A guard inside a nested block would be
#      destroyed at that block's end -- tearing the index down at once, or, in
#      a block the early returns are not inside, covering none of them.
#   4. Every `delete Dilithion::g_chainParams` AFTER the guard is DOMINATED by
#      an unconditional release -- the guard runs only at scope exit, i.e.
#      AFTER such a delete, and the sync threads read g_chainParams.
#   5. (panel fold 4 item 3) Every `utxo_set.Close()` and `blockchain.Close()`
#      AFTER the guard is DOMINATED by an unconditional release too. Releasing
#      an index JOINS its sync thread; the coinstats thread reads the UTXO set
#      (m_utxo_set->ReadUndoBlock) and both read the chain DB, so a Close that
#      runs first leaves a live thread reading a closed database for the whole
#      length of that join. Closing is not destroying, so rules 2/3 do not
#      cover it: this rule does.
#   6. (v4.6.0 lane A, A2) NO BARE WRITE to either index global, anywhere in
#      the main: no `g_tx_index.reset(...)` / `.release()` / `.swap(...)`, no
#      `g_tx_index = <anything but std::make_unique<...>>`, no
#      `std::move(g_tx_index)`, no `swap(..., g_tx_index)` -- and the same for
#      g_coin_stats_index. An index is released ONLY through
#      ReleaseNodeIndexes(), ReleaseTxIndexGlobal() or
#      ReleaseCoinStatsIndexGlobal(), which DETACH the global while holding
#      cs_main -- the lock the chain callbacks read it under -- and destroy it
#      outside that lock. A bare reset wrote the global with no
#      synchronisation against those callbacks, and the destructor joins only
#      the sync thread, not a callback already inside the index: a
#      use-after-free window at every release (register row
#      INDEX-CALLBACK-LAMBDA-READS-GLOBAL-UNIQUE-PTR-UNSYNCHRONISED-AT-SHUTDOWN).
#      Creation (`= std::make_unique<...>`) stays allowed: it happens before
#      that index's callbacks are registered, and the registration takes
#      cs_main.
#
# -- RULE 1: WHY "A WHOLE STATEMENT ON ITS OWN LINE" AND NOT A SUBSTRING ------
# The previous version matched `NodeIndexTeardownGuard <ident>;` anywhere on a
# line and took the brace depth AT THE START OF THE LINE. It therefore ACCEPTED
# shapes it claims to reject (panel fold 4 item 10):
#   * `if (false) { NodeIndexTeardownGuard g; }` on ONE line -- the guard is
#     destroyed at the end of that line, covering nothing. The depth check
#     missed it because the line STARTS at the right depth.
#   * `static NodeIndexTeardownGuard g;` -- static storage duration, so it is
#     destroyed AFTER main returns, i.e. after every local it exists to precede.
# Both are now rejected because the trimmed line must be EXACTLY the
# declaration. A declaration written in any other shape is reported as "a shape
# this check refuses to certify" rather than silently accepted: the rule FAILS
# CLOSED, which is the point.
#
# -- RULE 4/5: WHAT "DOMINATED" MEANS HERE, AND WHY ---------------------------
# The previous version accepted `if (false) ReleaseNodeIndexes();` as a release,
# because it matched the call as a substring within a 25-line window. A release
# that may not execute is not a release. A release R DOMINATES a target T when,
# with comments and strings stripped:
#   * R's trimmed line is EXACTLY `ReleaseNodeIndexes();` -- so no condition,
#     no `&&`, no ternary, nothing else on the line. (Until v4.6.0 lane A a
#     PAIR of bare `g_tx_index.reset();` / `g_coin_stats_index.reset();` lines
#     counted too; that pair is now the shape rule 6 rejects.)
#   * R is at brace depth D, T is at depth >= D; and
#   * nowhere between them does the depth reach BELOW D (measured as the MINIMUM
#     depth anywhere on each intervening line, not the line-start depth, so
#     `} else {` counts as a dip).
# In structured code that is exactly "R is unconditionally executed before T on
# every path that reaches T". T may sit deeper than R (both mains' catch blocks
# wrap the delete in `if (Dilithion::g_chainParams) { ... }`), which is fine:
# the guarded block is entered only after R has run.
#
# LIMITS, stated, because a PASS must not imply more than was checked:
#   * The stripper handles // and /* */ comments and "..." / '...' literals with
#     escapes; the mains contain no raw string literals (the stripper would need
#     extending if one appears).
#   * Dominance is TEXTUAL and assumes structured control flow. `goto`, a `case`
#     label, or a `default:` label inside the interval could break it, so the
#     rule FAILS CLOSED on any of those rather than reasoning about them.
#   * A release reached through a helper function, a macro, or a lambda is NOT
#     recognised -- only the literal form above.
#   * Rule 6 is TEXTUAL too: it sees the global by name. A write through an
#     alias (a reference or pointer to the unique_ptr) or a macro is not seen;
#     the mains contain none. Rule 6 does not check what the helpers do -- the
#     test arm index_release_waits_out_a_chain_callback_in_flight
#     (coinstatsindex_integration_tests) pins that the release waits out a
#     callback in flight.
#   * The rules say nothing about paths that exit BEFORE the guard is declared:
#     no index exists there.
#
# Self-test: scripts/check_index_teardown_guard.sh --self-test

set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

# Emit "<line>\t<depth-at-line-start>\t<min-depth-on-line>\t<code-stripped>"
strip_and_depth() {
    awk '
    BEGIN { depth = 0; inblock = 0 }
    {
        line = $0; out = ""; n = length(line); i = 1
        start_depth = depth
        min_depth = depth
        while (i <= n) {
            c = substr(line, i, 1); c2 = substr(line, i, 2)
            if (inblock) {
                if (c2 == "*/") { inblock = 0; i += 2; continue }
                i++; continue
            }
            if (c2 == "//") break
            if (c2 == "/*") { inblock = 1; i += 2; continue }
            if (c == "\"" || c == "\047") {
                q = c; i++
                while (i <= n && substr(line, i, 1) != q) {
                    if (substr(line, i, 1) == "\\") i++
                    i++
                }
                i++; out = out "\"\""; continue
            }
            if (c == "{") depth++
            if (c == "}") { depth--; if (depth < min_depth) min_depth = depth }
            out = out c; i++
        }
        printf "%d\t%d\t%d\t%s\n", NR, start_depth, min_depth, out
    }' "$1"
}

check_file() {   # $1 = a node main .cpp; echoes failures; returns 0 on pass
    local f="$1" fails=0 stripped
    if [ ! -f "$f" ]; then echo "  MISSING $f"; return 2; fi
    stripped="$(strip_and_depth "$f")" || { echo "  could not read $f"; return 2; }

    first_line() {   # $1 = ERE on stripped code; prints "line depth" of first match
        printf '%s\n' "$stripped" | awk -F'\t' -v re="$1" '$4 ~ re { print $1, $2; exit }'
    }
    local bc uc gd txi csi
    bc="$(first_line 'CBlockchainDB[ \t]+blockchain[ \t]*;')"
    uc="$(first_line 'CUTXOSet[ \t]+utxo_set[ \t]*;')"
    txi="$(first_line 'g_tx_index[ \t]*=[ \t]*std::make_unique')"
    csi="$(first_line 'g_coin_stats_index[ \t]*=[ \t]*std::make_unique')"

    # RULE 1. STRICT: the trimmed line IS the declaration, nothing else on it.
    # LOOSE: the old substring match, kept only to tell a MISSHAPEN declaration
    # (conditional / nested on one line / static / trailing statement) apart
    # from NO declaration at all -- the two need different operator messages.
    local strict_re='^[ \t]*NodeIndexTeardownGuard[ \t]+[A-Za-z_][A-Za-z0-9_]*[ \t]*;[ \t]*$'
    local loose_re='NodeIndexTeardownGuard[ \t]+[A-Za-z_][A-Za-z0-9_]*[ \t]*;'
    local count loose_count
    count="$(printf '%s\n' "$stripped" | awk -F'\t' -v re="$strict_re" '$4 ~ re' | wc -l | tr -d ' ')"
    loose_count="$(printf '%s\n' "$stripped" | awk -F'\t' -v re="$loose_re" '$4 ~ re' | wc -l | tr -d ' ')"
    gd="$(first_line "$strict_re")"

    if [ -z "$bc" ] || [ -z "$uc" ] || [ -z "$txi" ] || [ -z "$csi" ]; then
        echo "  FAIL: could not locate blockchain / utxo_set / the index creations in $f --"
        echo "        the guard cannot certify a layout it cannot find (a failure, not a skip)"
        return 1
    fi
    if [ "$count" != "1" ]; then
        echo "  FAIL: $f declares NodeIndexTeardownGuard $count time(s) as a whole statement"
        echo "        on its own line (expected exactly 1)."
        if [ "$loose_count" -gt "$count" ]; then
            echo "        $((loose_count - count)) further occurrence(s) are in a shape this"
            echo "        check REFUSES to certify -- a conditional or nested declaration"
            echo "        (if (...) { NodeIndexTeardownGuard g; }), a static one, or a line"
            echo "        carrying another statement. A guard destroyed at the end of a nested"
            echo "        block covers nothing; a static one is destroyed AFTER main's locals,"
            echo "        which is the bug it exists to prevent."
        else
            echo "        Without it, an early return after an index starts unwinds main's"
            echo "        locals under a running index sync thread (use-after-free on exit)."
        fi
        return 1
    fi
    local bl bd ul gl gdp tl cl
    bl="${bc% *}"; bd="${bc#* }"; ul="${uc% *}"
    gl="${gd% *}"; gdp="${gd#* }"; tl="${txi% *}"; cl="${csi% *}"
    if [ "$gl" -le "$bl" ] || [ "$gl" -le "$ul" ]; then
        echo "  FAIL: the guard (line $gl) is declared before blockchain (line $bl) or"
        echo "        utxo_set (line $ul): it would be destroyed AFTER them."
        fails=1
    fi
    if [ "$gl" -ge "$tl" ] || [ "$gl" -ge "$cl" ]; then
        echo "  FAIL: the guard (line $gl) is declared after an index is created"
        echo "        (txindex line $tl, coinstats line $cl): exits in between are uncovered."
        fails=1
    fi
    if [ "$gdp" != "$bd" ]; then
        echo "  FAIL: the guard (line $gl, brace depth $gdp) is not in blockchain's scope"
        echo "        (line $bl, depth $bd)."
        fails=1
    else
        local dip
        dip="$(printf '%s\n' "$stripped" | awk -F'\t' -v a="$bl" -v b="$gl" -v d="$bd" \
            '$1 > a && $1 <= b && $3 < d { print $1; exit }')"
        if [ -n "$dip" ]; then
            echo "  FAIL: blockchain's scope closes before the guard (depth drops at line $dip);"
            echo "        the guard sits in a different scope at the same depth."
            fails=1
        fi
    fi

    # Rules 4 and 5: every target after the guard is DOMINATED by an
    # unconditional release. One awk pass each; the target regex picks the rule.
    local target_re bad rule
    for rule in 4 5; do
        if [ "$rule" = "4" ]; then
            target_re='delete[ \t]+Dilithion::g_chainParams'
        else
            # bracket classes, not backslash escapes: awk -v processes escape
            # sequences in the value and warns about every \. \( \) it eats.
            target_re='(utxo_set|blockchain)[ \t]*[.][ \t]*Close[ \t]*[(][ \t]*[)]'
        fi
        bad="$(printf '%s\n' "$stripped" | awk -F'\t' -v g="$gl" -v re="$target_re" '
            { code[$1] = $4; sd[$1] = $2; md[$1] = $3; last = $1 }
            END {
                for (t = g + 1; t <= last; t++) {
                    if (code[t] !~ re) continue
                    ok = 0
                    for (r = t - 1; r > g && !ok; r--) {
                        # fail closed on anything that can break textual dominance
                        if (code[r] ~ /(^|[^A-Za-z0-9_])goto[ \t]/) break
                        if (code[r] ~ /^[ \t]*case[ \t][^:]*:/) break
                        if (code[r] ~ /^[ \t]*default[ \t]*:/) break
                        d = sd[r]
                        if (d > sd[t]) continue          # deeper than the target
                        single = (code[r] ~ /^[ \t]*ReleaseNodeIndexes[ \t]*\([ \t]*\)[ \t]*;[ \t]*$/)
                        if (!single) continue
                        dipped = 0
                        for (k = r + 1; k < t; k++) if (md[k] < d) { dipped = 1; break }
                        if (!dipped) ok = 1
                    }
                    if (!ok) print t
                }
            }')"
        if [ -n "$bad" ]; then
            if [ "$rule" = "4" ]; then
                echo "  FAIL: delete Dilithion::g_chainParams at line(s) $(echo $bad | tr '\n' ' ')"
                echo "        is not dominated by an unconditional ReleaseNodeIndexes() after the"
                echo "        guard. The sync threads read g_chainParams, and the guard runs only at"
                echo "        scope exit, i.e. AFTER this delete. A conditional release does not count."
            else
                echo "  FAIL: utxo_set/blockchain Close() at line(s) $(echo $bad | tr '\n' ' ')"
                echo "        is not dominated by an unconditional release after the guard."
                echo "        Releasing an index JOINS its sync thread; the coinstats thread reads"
                echo "        the UTXO set and both read the chain DB, so a Close that runs first"
                echo "        leaves a live thread reading a closed database (panel fold 4 item 3)."
            fi
            fails=1
        fi
    done

    # RULE 6: no bare write to either index global (see the header). Bracket
    # classes rather than backslash escapes, as above.
    local bare
    bare="$(printf '%s\n' "$stripped" | awk -F'\t' '
        {
            c = $4
            if (c ~ /(^|[^A-Za-z0-9_])g_(tx_index|coin_stats_index)[ \t]*[.][ \t]*(reset|release|swap)[ \t]*[(]/) { print $1; next }
            if (c ~ /std::move[ \t]*[(][ \t]*g_(tx_index|coin_stats_index)[ \t]*[)]/) { print $1; next }
            if (c ~ /(^|[^A-Za-z0-9_])swap[ \t]*[(][^)]*g_(tx_index|coin_stats_index)/) { print $1; next }
            t = c
            while (match(t, /(^|[^A-Za-z0-9_])g_(tx_index|coin_stats_index)[ \t]*=[^=]/)) {
                rest = substr(t, RSTART + RLENGTH - 1)
                if (rest !~ /^[ \t]*std::make_unique[ \t]*</) { print $1; next }
                t = substr(t, RSTART + RLENGTH)
            }
        }')"
    if [ -n "$bare" ]; then
        echo "  FAIL: a bare write to g_tx_index / g_coin_stats_index at line(s) $(echo $bare | tr '\n' ' ')"
        echo "        (reset / release / swap / move-out / reassignment). Release an index ONLY"
        echo "        through ReleaseNodeIndexes(), ReleaseTxIndexGlobal() or"
        echo "        ReleaseCoinStatsIndexGlobal(): they detach the global under cs_main, the"
        echo "        lock the chain callbacks read it under, and destroy it outside that lock."
        echo "        A bare reset can destroy the index under an in-flight callback (rule 6)."
        fails=1
    fi
    return $fails
}

if [ "${1:-}" = "--self-test" ]; then
    tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT INT TERM
    fails=0
    hdr='int main() {\n    try {\n        CBlockchainDB blockchain;\n        CUTXOSet utxo_set;\n'
    txs='        if (a) {\n            g_tx_index = std::make_unique<CTxIndex>();\n        }\n        if (b) {\n            g_coin_stats_index = std::make_unique<CCoinStatsIndex>();\n        }\n'
    tail_ok='        if (c) {\n            ReleaseNodeIndexes();\n            delete Dilithion::g_chainParams;\n            return 1;\n        }\n        ReleaseNodeIndexes();\n        delete Dilithion::g_chainParams;\n    } catch (...) {\n        ReleaseNodeIndexes();\n        if (Dilithion::g_chainParams) {\n            delete Dilithion::g_chainParams;\n        }\n        return 1;\n    }\n    return 0;\n}\n'
    # the PRE-lane-A tail: the bare reset pair as the release (rule 6 rejects it,
    # and it no longer counts as a release for rules 4/5)
    tail_pair='        g_tx_index.reset();\n        g_coin_stats_index.reset();\n        delete Dilithion::g_chainParams;\n    } catch (...) {}\n    return 0;\n}\n'
    guard='        NodeIndexTeardownGuard index_teardown_guard;\n'
    # the real shutdown shape: release, then close both databases, then delete
    tail_close_ok='        ReleaseNodeIndexes();\n        utxo_set.Close();\n        blockchain.Close();\n        delete Dilithion::g_chainParams;\n    } catch (...) {}\n    return 0;\n}\n'

    # POSITIVE: the real shape
    printf "$hdr$guard$txs$tail_ok" > "$tmp/g1.cpp"
    # POSITIVE: the real SHUTDOWN shape -- release before both Close()s. Rule 5
    # must ACCEPT this, or it only proves it can reject.
    printf "$hdr$guard$txs$tail_close_ok" > "$tmp/g2.cpp"
    # NEGATIVE: no guard at all (the 16b8b807 shape)
    printf "$hdr$txs$tail_ok" > "$tmp/b1.cpp"
    # NEGATIVE: the guard only in a comment
    printf "$hdr        // NodeIndexTeardownGuard index_teardown_guard;\n$txs$tail_ok" > "$tmp/b2.cpp"
    # NEGATIVE: declared after the first index creation
    printf "$hdr        if (a) {\n            g_tx_index = std::make_unique<CTxIndex>();\n        }\n$guard        if (b) {\n            g_coin_stats_index = std::make_unique<CCoinStatsIndex>();\n        }\n$tail_ok" > "$tmp/b3.cpp"
    # NEGATIVE: declared before utxo_set (destroyed after it)
    printf "int main() {\n    try {\n        CBlockchainDB blockchain;\n$guard        CUTXOSet utxo_set;\n$txs$tail_ok" > "$tmp/b4.cpp"
    # NEGATIVE: declared inside a nested block
    printf "$hdr        if (z) {\n            NodeIndexTeardownGuard index_teardown_guard;\n        }\n$txs$tail_ok" > "$tmp/b5.cpp"
    # NEGATIVE: same depth but a DIFFERENT scope (blockchain's block closed)
    printf "int main() {\n    try {\n        {\n            CBlockchainDB blockchain;\n            CUTXOSet utxo_set;\n        }\n        {\n            NodeIndexTeardownGuard index_teardown_guard;\n            g_tx_index = std::make_unique<CTxIndex>();\n            g_coin_stats_index = std::make_unique<CCoinStatsIndex>();\n        }\n    } catch (...) {}\n}\n" > "$tmp/b6.cpp"
    # NEGATIVE: a g_chainParams delete on an early exit with the indexes alive
    printf "$hdr$guard$txs        if (c) {\n            delete Dilithion::g_chainParams;\n            return 1;\n        }\n    } catch (...) {}\n    return 0;\n}\n" > "$tmp/b7.cpp"
    # NEGATIVE: declared twice
    printf "$hdr$guard$guard$txs$tail_ok" > "$tmp/b8.cpp"
    # NEGATIVE: the guard's name only inside a string literal
    printf "$hdr        const char* s = \"NodeIndexTeardownGuard g;\";\n$txs$tail_ok" > "$tmp/b9.cpp"
    # NEGATIVE (panel fold 4 item 10): a CONDITIONAL declaration whose whole
    # block sits on ONE line. The old check read the depth at the START of the
    # line, saw blockchain's depth, and accepted it.
    printf "$hdr        if (false) { NodeIndexTeardownGuard index_teardown_guard; }\n$txs$tail_ok" > "$tmp/b10.cpp"
    # NEGATIVE (panel fold 4 item 10): a STATIC guard -- destroyed after main
    # returns, i.e. after every local it exists to precede.
    printf "$hdr        static NodeIndexTeardownGuard index_teardown_guard;\n$txs$tail_ok" > "$tmp/b11.cpp"
    # NEGATIVE (panel fold 4 item 10): a CONDITIONAL release before the delete.
    printf "$hdr$guard$txs        if (c) {\n            if (false) ReleaseNodeIndexes();\n            delete Dilithion::g_chainParams;\n            return 1;\n        }\n    } catch (...) {}\n    return 0;\n}\n" > "$tmp/b12.cpp"
    # NEGATIVE (panel fold 4 item 3): utxo_set.Close() BEFORE the release -- the
    # coinstats sync thread reads the UTXO set and is joined by that release, so
    # the close runs while it is still reading.
    printf "$hdr$guard$txs        utxo_set.Close();\n        ReleaseNodeIndexes();\n        blockchain.Close();\n        delete Dilithion::g_chainParams;\n    } catch (...) {}\n    return 0;\n}\n" > "$tmp/b13.cpp"
    # NEGATIVE: a declaration with another statement on the same line -- not a
    # bug by itself, but a shape this check will not certify (fail closed).
    printf "$hdr        NodeIndexTeardownGuard index_teardown_guard; f();\n$txs$tail_ok" > "$tmp/b14.cpp"
    # v4.6.0 lane A (A2), rule 6. Each fixture below is otherwise the ACCEPTED
    # g1 shape, so the only thing that can reject it is the bare write.
    # NEGATIVE: the pre-lane-A release -- the bare reset pair before the delete.
    printf "$hdr$guard$txs$tail_pair" > "$tmp/b15.cpp"
    # NEGATIVE: a bare reset at a startup refusal (no delete / Close after it,
    # so ONLY rule 6 can see it).
    printf "$hdr$guard        if (a) {\n            g_tx_index = std::make_unique<CTxIndex>();\n            if (refuse) {\n                g_tx_index.reset();\n                return 1;\n            }\n        }\n        if (b) {\n            g_coin_stats_index = std::make_unique<CCoinStatsIndex>();\n        }\n$tail_ok" > "$tmp/b16.cpp"
    # NEGATIVE: reassignment to null
    printf "$hdr$guard$txs        g_coin_stats_index = nullptr;\n$tail_ok" > "$tmp/b17.cpp"
    # NEGATIVE: moved out of the global without the lock
    printf "$hdr$guard$txs        auto owned = std::move(g_tx_index);\n$tail_ok" > "$tmp/b18.cpp"
    # NEGATIVE: release() (leaks, and still an unsynchronised write)
    printf "$hdr$guard$txs        g_coin_stats_index.release();\n$tail_ok" > "$tmp/b19.cpp"
    # NEGATIVE: swapped out
    printf "$hdr$guard$txs        std::swap(spare, g_tx_index);\n$tail_ok" > "$tmp/b20.cpp"
    # POSITIVE: the per-index helpers at startup refusals, plus the READS a real
    # main makes (member calls, null tests, comparisons) -- rule 6 must not
    # reject a read, or it only proves it can reject.
    printf "$hdr$guard        if (a) {\n            g_tx_index = std::make_unique<CTxIndex>();\n            if (!g_tx_index->Init(d)) return 1;\n            if (g_tx_index != nullptr && refuse) {\n                ReleaseTxIndexGlobal();\n                return 1;\n            }\n        }\n        if (b) {\n            g_coin_stats_index = std::make_unique<CCoinStatsIndex>();\n            if (g_coin_stats_index == nullptr || refuse) {\n                ReleaseCoinStatsIndexGlobal();\n                return 1;\n            }\n        }\n        bool on = (g_tx_index) ? true : false;\n$tail_ok" > "$tmp/g3.cpp"

    for f in b1 b2 b3 b4 b5 b6 b7 b8 b9 b10 b11 b12 b13 b14 b15 b16 b17 b18 b19 b20; do
        if check_file "$tmp/$f.cpp" >/dev/null 2>&1; then
            echo "  FAIL  reject $f: a main that leaks a running index past its locals was accepted"
            fails=$((fails+1))
        else
            echo "  PASS  reject $f"
        fi
    done
    for f in g1 g2 g3; do
        if check_file "$tmp/$f.cpp" >/dev/null 2>&1; then
            echo "  PASS  accept $f (a correct shape is accepted)"
        else
            echo "  FAIL  accept $f: the correct shape was rejected -- this guard would"
            echo "        reject everything, which proves nothing"
            check_file "$tmp/$f.cpp"
            fails=$((fails+1))
        fi
    done
    echo
    if [ "$fails" -ne 0 ]; then
        echo "===== index teardown guard SELF-TEST: FAIL ($fails) ====="; exit 1
    fi
    echo "===== index teardown guard SELF-TEST: PASS (20 rejected, 3 accepted) ====="
    exit 0
fi

cd "$ROOT" || exit 2
rc=0
for f in src/node/dilithion-node.cpp src/node/dilv-node.cpp; do
    out="$(check_file "$f")"; frc=$?
    [ -n "$out" ] && printf '%s\n' "$out"
    if [ "$frc" -ne 0 ]; then rc=1; else echo "  - $f: guard in blockchain's scope, before every index; every g_chainParams delete and every utxo_set/blockchain Close() after it is dominated by an unconditional release; no bare write to either index global"; fi
done
if [ "$rc" -ne 0 ]; then
    echo "===== index teardown guard: FAIL ====="
    exit 1
fi
echo "===== index teardown guard: PASS ====="
exit 0
