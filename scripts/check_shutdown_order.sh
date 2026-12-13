#!/usr/bin/env bash
# ==============================================================================
# check_shutdown_order.sh -- a REGRESSION TRIPWIRE for the node mains' shutdown
# order: every PRODUCER stops before anything a producer reads is nulled or
# freed, on the normal path AND on every early exit / exception.
# ==============================================================================
#
# SCOPE -- read this before trusting a PASS (lane E fold, rounds 2-5).
#   This is a TEXTUAL tripwire against ACCIDENTAL reordering by honest edits:
#   a free moved above the quiesce, a guard dropped, a bare null re-added, I/O
#   put back into the signal handler. It is NOT a proof against adversarial
#   code shapes -- four review rounds each found a new shape it missed -- and
#   a PASS must not be read as one. It does NOT reason about:
#     * preprocessor branches (#if / #ifdef / #else), beyond failing closed
#       when a PINNED statement (below) sits inside any open #if block;
#     * macros: a pinned call spelled through a macro is not seen;
#     * lambdas and local functions: a pinned call inside one does not count
#       as the call, and a free inside one is judged only by its text;
#     * goto, and a `return` inside the shutdown section;
#     * duplicated definitions -- these FAIL CLOSED (rule D) rather than being
#       reasoned about;
#     * anything at runtime.
#   The LOAD-BEARING guarantees are elsewhere:
#     * scripts/shutdown_unwind_order_test.sh measures the unwind order on both
#       real node binaries: every CNode* holder's join COMPLETES (a completion
#       marker, not a stage banner) before the CNode free;
#     * src/test/shutdown_order_tests.cpp pins StopProducers()' step set and
#       order, the failed-stop path and the guard/detach semantics;
#     * code review.
#
# v4.6.0 lane E. A PRODUCER is a thread that can run validation (ConnectTip and
# the chain callbacks), network, mining or RPC code. The mains used to:
#   E1  null g_node_context.cooldown_tracker -- the GATE of the VDF cooldown
#       consensus check in ConnectTip -- without cs_main, before CConnman, RPC
#       and the block validation queue were stopped;
#   E2  reset g_node_context.sync_coordinator (and null ibd_coordinator) in the
#       first shutdown stage while the queue worker dereferences it after every
#       connect, outside cs_main;
#   E3  null and free the fee estimator before the queue stopped;
#   E4  destroy `wallet` on an exception with the queue still able to fire the
#       [&wallet] chain callbacks (the guard that stopped the queue was
#       declared EARLIER, so it ran LATER);
#   E5  call rpc_server->Stop() from the signal handler, racing main's Stop().
# The order lives in NodeContext::StopProducers() / QuiesceAndDetach() and the
# scope-exit NodeQuiesceGuard (src/core/node_context.h). THIS script pins that
# the mains USE them where it matters -- a unit test of a helper cannot see a
# main that stops calling it.
#
# WHAT IS PINNED, per main, with comments and string literals stripped. The
# SHUTDOWN SECTION is from `ArmWatchdog(config.shutdown_timeout)` at main's
# try-scope depth to the end of that scope.
#
# A PINNED STATEMENT is a line that is exactly `<call>;` and EITHER
#   (a) sits at try-scope depth, with the nearest code line above it ending a
#       statement or a block (`;`, `{` or `}`) -- so it is not the body of an
#       unbraced if / else / for, nor the tail of a multi-line condition; OR
#   (b) is the ONLY statement of a block `if (<its existence guard>) {` ...
#       `}` whose `if` line itself is at try-scope depth and satisfies (a).
#       The guard is fixed per call (`p2p_maint_thread.joinable()`,
#       `g_node_context.connman`, `integrity_monitor`), so `if (false) {`
#       is not one;
# and in both cases it is not inside an open #if / #ifdef block. A copy of the
# call inside a braced `if (false) { ... }`, a lambda or any other nested block
# is NOT the pinned statement (round 2: such decoys satisfied rule 3b).
#
#   D. Each of these is DEFINED EXACTLY ONCE in the main (a forward declaration
#      does not count): `void SignalHandler(`, `DetachLegacyNodeState(`, `struct
#      NodeContextShutdownGuard`, the `node_context_shutdown_guard{` object,
#      `struct MaintThreadJoiner`, the `p2p_maint_joiner{` object, `CAsyncBroadcaster
#      async_broadcaster(`, `CRPCServer rpc_server(`. The rules below read the
#      first definition; a second one (an #ifdef twin) would go unchecked, so it
#      fails instead. The two file-scope FUNCTIONS count DEFINITIONS at any
#      depth (inside `extern "C" { }` or a namespace too): a `void NAME(` or a
#      line-final `void NAME` signature, or a line starting `NAME(` under a
#      line that ends in a bare `void` return type -- where identifier tokens
#      (`__cdecl`, `WINAPI`) and `__attribute__((...))` may sit between
#      `void` and NAME, NAME may be written `::NAME`, and `auto` stands in
#      for `void` (a trailing return type) -- each only when its first `{`
#      comes before its first `;`. A call of the function (a wrapper, a
#      macro, a lambda) is not a definition and is not counted. Rules 7 and
#      10 read the body with the SAME definition test, so a forward
#      declaration split over lines is skipped, never walked into the next
#      function.
#   1. The section contains EXACTLY ONE whole-statement line
#      `g_node_context.QuiesceAndDetach(NodeContext::DETACH_ALL);` at try-scope
#      depth, and it is a pinned statement.
#   2. These FREES in the section come AFTER it and are dominated by it (no
#      dip below its depth in between): fee_estimator_owner.reset(),
#      ShutdownSignatureVerifier(), g_node_context.Shutdown(),
#      g_node_context.connman->StopNodes() (the CNode free),
#      DFMP::ShutdownDFMP(, ReleaseNodeIndexes(), utxo_set.Close(),
#      blockchain.Close(), delete g_tx_relay_manager, delete
#      Dilithion::g_chainParams. Each must be PRESENT (a target the check
#      cannot find is a failure, not a skip). The deletes match `delete x` and
#      `delete(x)`. 2b: before the quiesce, no `g_node_context.<x>`
#      reset()/release()/= nullptr and no `delete` / `delete(` -- a
#      NAMED-SHAPE net, not "every free": a free of some other owner that is
#      in neither list is not seen (see LIMITS).
#   3. The main's OWN reader threads, which StopProducers() cannot reach, and
#      the CNode* holders it stops by hand: p2p_maint_thread.join() (exactly
#      once in the section), cached_stats.Stop(), integrity_monitor->Stop(),
#      rpc_server.Stop(), http_server.Stop(), connman->StopThreads() -- none
#      after the quiesce. 3a: each has a PINNED statement before the quiesce,
#      and connman->StopNodes() a pinned statement after it (a copy inside a
#      dead block or a lambda does not count). 3b (E2, normal path), over the
#      FIRST PINNED statement of each: join < rpc_server.Stop() <
#      connman->StopThreads(), http_server.Stop() < connman->StopThreads(), and
#      connman->StopThreads() < the quiesce < connman->StopNodes() -- every
#      CNode* holder (the maintenance thread, the RPC workers, the net threads;
#      the broadcaster and headers threads inside the quiesce) stops before the
#      CNode free, and RPC stops before CConnman, as in Bitcoin Core. A copy of
#      a call in a nested block (an early-exit branch) is not a pinned
#      statement, so it neither satisfies nor breaks the order.
#   4. NO BARE WRITE anywhere in the main to a pointer QuiesceAndDetach()
#      owns: `g_node_context.{cooldown_tracker,ibd_coordinator,vdf_miner,
#      peer_mik_tracker,miner,rpc_server,http_server,async_broadcaster,wallet,
#      message_processor} = nullptr|NULL|0`, `g_fee_estimator =
#      nullptr|NULL|0`, any reset/release/swap/move-out of
#      g_node_context.sync_coordinator, or an assignment to it other than
#      `= [::]std::make_unique<...>`. Those were the E1/E2/E3 shapes. A
#      statement wrapped after a plain `=`, an open `(` or a bare `delete` is
#      read together with the next code line (blank and preprocessor lines
#      skipped) in rules 2b, 4, 4b, 8 and 9b, so `x =` / `nullptr;` is the
#      same write as `x = nullptr;`. 4b: the GLOBAL copies the detach also
#      owns -- g_message_processor (`store(nullptr)`, `store(nullptr, <order>)`
#      or `= nullptr`), g_async_broadcaster, g_node_state.{wallet,rpc_server,
#      http_server,miner} -- are nulled only inside DetachLegacyNodeState, in
#      their file-scope definition (a line wholly at file scope with no brace
#      on it: a one-line function body is NOT file scope), or in the shutdown
#      section dominated by the quiesce.
#   5. Every listed PRODUCER-READ LOCAL is followed by
#      `NodeQuiesceGuard <id>{NodeContext::<ITS TOKEN>};` -- a whole statement
#      at try-scope depth, a pinned statement -- with NO `return`, NO `throw`
#      and no other listed local's declaration between them, and no dip below
#      that depth. A NodeQuiesceGuard in any other shape (nested, static,
#      conditional, a second statement on the line, inside #if) fails closed.
#   6. Publications: `g_node_context.rpc_server = &rpc_server;`,
#      `g_node_context.http_server = &http_server;` and, on DIL,
#      `g_node_context.miner = &miner;` exist (StopProducers() reaches those
#      producers ONLY through them); and every `g_node_context.<producer or
#      consensus-read field> = &<local>;` publishes a LISTED local -- so a new
#      publication without a guard fails.
#   7. SignalHandler is FLAG STORES ONLY (lane E fold, E3): every statement in
#      its body is `g_node_state.running = false;` or `g_shutdown_signal =
#      <param>;`, and the first is present. ANY call -- LogPrintf, std::cout,
#      ->Stop(), .store(...) -- or any control flow fails: a POSIX signal that
#      lands on a thread inside the logger's non-recursive mutex deadlocks the
#      handler before shutdown is requested.
#   8. Every `delete Dilithion::g_chainParams` in the try-scope AFTER the block
#      validation queue is started -- the early exits, not only the normal
#      path -- is DOMINATED by a pinned `g_node_context.StopProducers();` or the
#      DETACH_ALL quiesce: no dip below the StopProducers() line's own depth
#      between the two (a StopProducers() in an EARLIER, already-closed branch
#      does not count). Producers (the HTTP/REST workers, the queue, the
#      headers threads) read g_chainParams, and the scope-exit guards stop them
#      only AFTER such a delete. Same shape as the index guard's rule 4. Its
#      backward scan gives up (fails closed) at a `goto` statement or a
#      `case` / `default` label -- a StopProducers() in ANOTHER case of the same
#      switch does not dominate (fixture b72). It does not recognise goto
#      LABELS; no other rule knows about goto at all.
#   9. The UNWIND layout (lane E fold, E2): the NodeContextShutdownGuard object
#      (`} node_context_shutdown_guard{...};`, whose g_node_context.Shutdown()
#      is the CNode free on an early exit) is declared at try-scope depth
#      BEFORE the CNode* holders the main owns -- `CAsyncBroadcaster
#      async_broadcaster(`, the `} p2p_maint_joiner{...};` object, `CRPCServer
#      rpc_server(` -- and before every NodeQuiesceGuard, so on an unwind all
#      of them are gone before it runs. 9b: EVERY CNode-free entry point in the
#      main -- `connman->Stop(`, `connman->StopNodes(` (also through
#      `.get()`), connman reset/release/swap/`= nullptr`/move-out, and
#      `g_node_context.Shutdown(` / `g_node_context.Reset(` -- is in the
#      shutdown section dominated by the quiesce, except a
#      `g_node_context.Shutdown()` within the NodeContextShutdownGuard struct's
#      lines (its destructor; the rule does not tell one member function of
#      that struct from another).
#  10. The NODE-MAIN POLICY (lane E fold, E1/E5/E6): exactly one pinned
#      `g_node_context.AdoptNodeMainShutdownPolicy(config.shutdown_timeout,
#      &DetachLegacyNodeState);` at try-scope depth, after the
#      NodeContextShutdownGuard and before the first NodeQuiesceGuard and the
#      first `g_node_context.StopProducers();`. `static void
#      DetachLegacyNodeState(unsigned <p>)`'s body is NOTHING BUT clauses
#      `if (<p> & NodeContext::DETACH_<X>) <copy> = nullptr;` (braced or not),
#      and it has such a clause, under the right token, for every legacy copy
#      the main publishes: `g_node_state.<f> = &` for f in rpc_server /
#      http_server / miner / wallet, and `g_async_broadcaster = &`. (A clause
#      behind `if (false)` or any other statement fails the whole body.)
#
# LIMITS, stated, because a PASS must not imply more than was checked (and see
# SCOPE above):
#   * Textual, with the same stripper and structured-control-flow assumption
#     as scripts/check_index_teardown_guard.sh. A source line holding a TAB is
#     cut at the tab.
#   * Rule 5 cannot see an exception thrown by a CALL between a local and its
#     guard; the guards are placed immediately after each local's publication
#     so that window holds only the publication itself.
#   * Rule 5 knows the locals, and rule 9 the main-owned CNode* holders, by
#     NAME (the lists below): a new one must be added there. A new
#     producer-read local published through g_node_context is caught by rule 6;
#     one captured only by a lambda is not.
#   * Rules 2/3 say nothing about what StopProducers() stops or in what order;
#     shutdown_order_tests pins that (the step set and order, exactly).
#   * Rule 2's free list and rule 2b's shapes are NAMED: a free of a new owner
#     (say `foo_owner.reset()` before the quiesce) is not seen until it is
#     added.
#   * Line wraps the join does NOT read (measured round 4, not handled): a
#     wrap BEFORE the `=` (`x` / `= nullptr;` -- the repo's .clang-format
#     breaks after operators), and a wrapped publication in rules 6 and 10
#     (`g_node_context.vdf_miner =` / `&vdf_miner;`), which those rules then
#     do not see. A global copy defined inside a namespace block fails rule 4b
#     (its definition exemption is file scope only).
#   * Rule D counts a MEMBER function named SignalHandler or
#     DetachLegacyNodeState (`struct S { void SignalHandler(int) { } };`) as
#     a second definition and fails closed; rename the member. Return-type
#     spellings other than those rule D lists (a macro return type, a
#     function-pointer typedef) are not counted.
#   * DELIBERATE STYLE PINS that fail CORRECT code written another way: rule
#     1's and 10's "exactly one", rule 3's fixed existence guards, rule 7's two
#     plain stores (an atomic `.store(false)` fails), rule 10's `= nullptr`
#     (`= NULL` fails), rules 7's and 10's one-line `void SignalHandler(int` /
#     `static void DetachLegacyNodeState(unsigned` signatures (a signature
#     split over lines is "cannot locate"), rule 2's one-line normal-path
#     frees. Change the rule together with the code.
#
# Self-test: scripts/check_shutdown_order.sh --self-test
#   Every NEGATIVE fixture names the rule that must reject it (the FAIL[<rule>]
#   tag in the output); a rejection for any other reason -- a crash included --
#   fails the self-test.

set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

# Emit "<line>\t<depth-at-line-start>\t<min-depth-on-line>\t<code-stripped>"
# (identical to check_index_teardown_guard.sh's stripper).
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

# Shared awk code for the rules that pin a STATEMENT (round 2). LOADREC loads
# the stripped lines into code[]/sd[]/md[] and records pp[] = the number of
# #if/#ifdef/#ifndef blocks open at the START of each line. qualifies(L, sre,
# gre, D) is the PINNED STATEMENT test in the header: line L matches the
# whole-statement ERE sre, is outside every #if, and is either unconditional
# at depth D or the only statement of `if (<gre>) {` ... `}` opened at D.
LOADREC='
{ code[$1] = $4; sd[$1] = $2; md[$1] = $3; last = $1; pp[$1] = ppd
  c0 = $4; sub(/^[ \t]+/, "", c0)
  if (c0 ~ /^#[ \t]*if/) ppd++
  else if (c0 ~ /^#[ \t]*endif/) { ppd--; if (ppd < 0) ppd = 0 } }
'
AWKLIB='
function trim(s) { gsub(/^[ \t]+|[ \t]+$/, "", s); return s }
function prevcode(L,   k, c) { for (k = L - 1; k > 0; k--) { c = trim(code[k]); if (c != "" && c !~ /^#/) return k } return 0 }
function nextcode(L,   k, c) { for (k = L + 1; k <= last; k++) { c = trim(code[k]); if (c != "" && c !~ /^#/) return k } return 0 }
function braced_above(L,   k) { k = prevcode(L); if (!k) return 1; return (trim(code[k]) ~ /[;{}]$/) }
function qualifies(L, sre, gre, D,   k, n) {
    if (code[L] !~ sre || pp[L] > 0) return 0
    if (sd[L] == D && md[L] == D) return braced_above(L)
    if (gre == "" || sd[L] != D + 1 || md[L] != D + 1) return 0
    k = prevcode(L); n = nextcode(L)
    if (!k || !n || pp[k] > 0) return 0
    if (sd[k] != D || md[k] != D || code[k] !~ gre || !braced_above(k)) return 0
    if (trim(code[n]) != "}" || sd[n] != D + 1 || md[n] != D) return 0
    return 1
}
'
# Round 5: ONE definition test for every reader of a function (rule D, fn_body,
# fn_range). isdef(L, pos) is 1 when, scanning code[] from column pos of line L
# onward, the first `{` comes before the first `;` -- a definition, not a
# (possibly multi-line) forward declaration. Needs code[] and last.
DEFLIB='
function isdef(L, pos,   k, s, i, ch) {
    s = substr(code[L], pos)
    for (k = L; k <= last; k++) {
        if (k > L) s = code[k]
        for (i = 1; i <= length(s); i++) {
            ch = substr(s, i, 1)
            if (ch == "{") return 1
            if (ch == ";") return 0
        }
    }
    return 0
}
'
# Round 3: an assignment WRAPPED after its `=` (`x =` on one line, the value on
# the next -- the real mains wrap `sync_coordinator =` this way) is read as ONE
# statement. joined(t) returns code[t] with the next code line appended when
# code[t] ends in a plain `=` (not ==, !=, <=, >= or a compound `op=`, /= and
# %= included) or, round 4, in an open `(` (`x.store(` / `nullptr);`). Blank
# and preprocessor lines between the two are skipped (round 4: `x =` /
# `#ifdef` / `value;` read the #ifdef line as the value). Needs code[] and last.
JOINLIB='
function wraps(c,   s, p) {
    s = c; sub(/[ \t]+$/, "", s)
    if (s ~ /[(]$/) return 1
    if (s ~ /(^|[^A-Za-z0-9_])delete$/) return 1
    if (substr(s, length(s), 1) != "=") return 0
    p = substr(s, length(s) - 1, 1)
    return (length(s) < 2 || index("=!<>+-*/%&|^", p) == 0)
}
function joined(t,   k, c) {
    c = code[t]
    if (!wraps(c)) return c
    for (k = t + 1; k <= last && (code[k] ~ /^[ \t]*$/ || code[k] ~ /^[ \t]*#/); k++) ;
    if (k <= last) c = c " " code[k]
    return c
}
'

# Pinned statements (whole-statement EREs) and their existence guards.
ws='[ \t]*'
S_JOIN="^${ws}p2p_maint_thread${ws}[.]${ws}join${ws}[(]${ws}[)]${ws};${ws}\$"
G_JOIN="^${ws}if${ws}[(]${ws}p2p_maint_thread${ws}[.]${ws}joinable${ws}[(]${ws}[)]${ws}[)]${ws}[{]${ws}\$"
S_RPC="^${ws}rpc_server${ws}[.]${ws}Stop${ws}[(]${ws}[)]${ws};${ws}\$"
S_HTTP="^${ws}http_server${ws}[.]${ws}Stop${ws}[(]${ws}[)]${ws};${ws}\$"
S_STATS="^${ws}cached_stats${ws}[.]${ws}Stop${ws}[(]${ws}[)]${ws};${ws}\$"
S_INTEG="^${ws}integrity_monitor${ws}->${ws}Stop${ws}[(]${ws}[)]${ws};${ws}\$"
G_INTEG="^${ws}if${ws}[(]${ws}integrity_monitor${ws}[)]${ws}[{]${ws}\$"
S_THREADS="^${ws}g_node_context[.]connman${ws}->${ws}StopThreads${ws}[(]${ws}[)]${ws};${ws}\$"
S_NODES="^${ws}g_node_context[.]connman${ws}->${ws}StopNodes${ws}[(]${ws}[)]${ws};${ws}\$"
G_CONN="^${ws}if${ws}[(]${ws}g_node_context[.]connman${ws}[)]${ws}[{]${ws}\$"
S_QUIESCE="^${ws}g_node_context[.]QuiesceAndDetach${ws}[(]${ws}NodeContext::DETACH_ALL${ws}[)]${ws};${ws}\$"
S_STOPPROD="^${ws}g_node_context[.]StopProducers${ws}[(]${ws}[)]${ws};${ws}\$"

# The producer-read locals, per profile: "<label>|<declaration ERE>|<token>".
# Bracket classes, not backslash escapes: awk -v processes escapes in values.
profile_locals() {
    case "$1" in
        dil|dilv)
            echo 'fee_estimator_owner|unique_ptr<policy::fee_estimator::CBlockPolicyEstimator>[ \t]+fee_estimator_owner[ \t]*;|DETACH_FEE_ESTIMATOR'
            echo 'message_processor|CNetMessageProcessor[ \t]+message_processor[ \t]*[(]|DETACH_MESSAGE_PROCESSOR'
            echo 'async_broadcaster|CAsyncBroadcaster[ \t]+async_broadcaster[ \t]*[(]|DETACH_ASYNC_BROADCASTER'
            echo 'http_server|CHttpServer[ \t]+http_server[ \t]*[(]|DETACH_HTTP_SERVER'
            echo 'cached_stats|CCachedChainStats[ \t]+cached_stats[ \t]*;|DETACH_NONE'
            [ "$1" = dil ] && echo 'miner|CMiningController[ \t]+miner[ \t]*[(]|DETACH_MINER'
            echo 'cooldown_tracker|CCooldownTracker[ \t]+cooldown_tracker[ \t]*[(]|DETACH_COOLDOWN_TRACKER'
            [ "$1" = dilv ] && echo 'peer_mik_tracker|CPeerMIKTracker[ \t]+peer_mik_tracker[ \t]*;|DETACH_PEER_MIK_TRACKER'
            echo 'vdf_miner|CVDFMiner[ \t]+vdf_miner[ \t]*;|DETACH_VDF_MINER'
            echo 'wallet|CWallet[ \t]+wallet[ \t]*;|DETACH_WALLET'
            echo 'socket_init|CSocketInit[ \t]+socket_init[ \t]*;|DETACH_NONE'
            echo 'rpc_server|CRPCServer[ \t]+rpc_server[ \t]*[(]|DETACH_RPC_SERVER'
            echo 'dna_rpc|unique_ptr<digital_dna::DigitalDNARpc>[ \t]+dna_rpc[ \t]*;|DETACH_NONE'
            echo 'ibd_coordinator|CIbdCoordinator[ \t]+ibd_coordinator[ \t]*[(]|DETACH_IBD_COORDINATOR'
            ;;
        fixture)
            echo 'async_broadcaster|CAsyncBroadcaster[ \t]+async_broadcaster[ \t]*[(]|DETACH_ASYNC_BROADCASTER'
            echo 'wallet|CWallet[ \t]+wallet[ \t]*;|DETACH_WALLET'
            echo 'cooldown_tracker|CCooldownTracker[ \t]+cooldown_tracker[ \t]*[(]|DETACH_COOLDOWN_TRACKER'
            echo 'rpc_server|CRPCServer[ \t]+rpc_server[ \t]*[(]|DETACH_RPC_SERVER'
            ;;
    esac
}

# Required g_node_context publications, per profile (whole statements).
profile_publications() {
    case "$1" in
        dil) echo 'rpc_server'; echo 'http_server'; echo 'miner' ;;
        dilv) echo 'rpc_server'; echo 'http_server' ;;
        fixture) echo 'rpc_server' ;;
    esac
}

# The DETACH token that owns each legacy copy (rule 10).
legacy_token() {
    case "$1" in
        g_node_state.rpc_server)  echo DETACH_RPC_SERVER ;;
        g_node_state.http_server) echo DETACH_HTTP_SERVER ;;
        g_node_state.miner)       echo DETACH_MINER ;;
        g_node_state.wallet)      echo DETACH_WALLET ;;
        g_async_broadcaster)      echo DETACH_ASYNC_BROADCASTER ;;
    esac
}

check_file() {   # $1 = main .cpp, $2 = profile; echoes failures; returns 0 on pass
    local f="$1" prof="$2" fails=0 stripped
    if [ ! -f "$f" ]; then echo "  MISSING $f"; return 2; fi
    stripped="$(strip_and_depth "$f")" || { echo "  could not read $f"; return 2; }

    first_line() {   # $1 = ERE on stripped code; prints "line depth"
        printf '%s\n' "$stripped" | awk -F'\t' -v re="$1" '$4 ~ re { print $1, $2; exit }'
    }
    # Prints the line number of the nearest code line above $1 when that line
    # does NOT end a statement or a block -- i.e. $1 is the body of an unbraced
    # control statement (or the tail of a multi-line one). Nothing = braced.
    unbraced_above() {
        printf '%s\n' "$stripped" | awk -F'\t' -v t="$1" '
            $1 >= t { exit }
            {
                c = $4; gsub(/^[ \t]+|[ \t]+$/, "", c)
                if (c != "" && c !~ /^#/) { last = c; ln = $1 }
            }
            END { if (last != "" && last !~ /[;{}]$/) print ln }'
    }
    # Number of #if/#ifdef/#ifndef blocks open at the start of line $1.
    pp_at() {
        printf '%s\n' "$stripped" | awk -F'\t' -v t="$1" "$LOADREC"'
            END { print pp[t] + 0 }'
    }
    # First PINNED statement (header) matching whole-statement ERE $1 (guard
    # ERE $2, may be empty) strictly between lines $3 and $4; prints 0 if none.
    first_pinned() {
        printf '%s\n' "$stripped" | awk -F'\t' -v sre="$1" -v gre="$2" -v a="$3" -v b="$4" -v D="$D" "$AWKLIB$LOADREC"'
            END { for (t = a + 1; t < b; t++) if (qualifies(t, sre, gre, D)) { print t; exit } print 0 }'
    }
    # DEFINITIONS matching ERE $1 (a line ending in `;` is a declaration).
    count_defs() {
        printf '%s\n' "$stripped" | awk -F'\t' -v re="$1" '$4 ~ re && $4 !~ /;[ \t]*$/' | wc -l | tr -d ' '
    }
    # Collects the body of the function whose signature matches ERE $1 (text
    # between its opening brace and the matching close, comments and string
    # literals already stripped). Prints NOFN when there is no such function.
    # Round 5: the walk starts at the first signature match that is a
    # DEFINITION by rule D's own test (isdef: its first `{` comes before its
    # first `;`), so a forward declaration split over lines is skipped and
    # never walks into the next function. Rule D guarantees there is only one.
    fn_body() {
        printf '%s\n' "$stripped" | awk -F'\t' -v re="$1" "$DEFLIB"'
            { code[$1] = $4; last = $1 }
            END {
                start = 0
                for (L = 1; L <= last && !start; L++)
                    if (match(code[L], re) && isdef(L, RSTART + RLENGTH)) { start = L; pos = RSTART }
                if (!start) { print "NOFN"; exit }
                d = 0; opened = 0; done = 0; body = ""
                for (L = start; L <= last && !done; L++) {
                    s = code[L]; if (L == start) s = substr(s, pos)
                    n = length(s)
                    for (i = 1; i <= n; i++) {
                        ch = substr(s, i, 1)
                        if (ch == "{") { d++; if (!opened) { opened = 1; continue } }
                        if (ch == "}") { d--; if (opened && d == 0) { done = 1; break } }
                        if (opened) body = body ch
                    }
                    if (opened) body = body " "
                }
                print body
            }'
    }
    # Prints "<first line> <last line>" of the definition whose signature
    # matches ERE $1 (same definition test and brace walk as fn_body), or nothing.
    fn_range() {
        printf '%s\n' "$stripped" | awk -F'\t' -v re="$1" "$DEFLIB"'
            { code[$1] = $4; last = $1 }
            END {
                start = 0
                for (L = 1; L <= last && !start; L++)
                    if (match(code[L], re) && isdef(L, RSTART + RLENGTH)) { start = L; pos = RSTART }
                if (!start) exit
                d = 0; opened = 0; done = 0
                for (L = start; L <= last && !done; L++) {
                    s = code[L]; if (L == start) s = substr(s, pos)
                    n = length(s)
                    for (i = 1; i <= n; i++) {
                        ch = substr(s, i, 1)
                        if (ch == "{") { d++; opened = 1 }
                        if (ch == "}") { d--; if (opened && d == 0) { done = 1; endl = L; break } }
                    }
                }
                if (done) print start, endl
            }'
    }

    local bc D
    bc="$(first_line 'CBlockchainDB[ \t]+blockchain[ \t]*;')"
    if [ -z "$bc" ]; then
        echo "  FAIL[SETUP]: cannot locate \`CBlockchainDB blockchain;\` in $f -- no try-scope"
        echo "        depth to certify against (a failure, not a skip)"
        return 1
    fi
    D="${bc#* }"

    # RULE D: every definition a rule reads is unique. Mode "def" skips a
    # forward declaration (a line ending in `;`); an OBJECT declaration ends in
    # `;` itself, so mode "all" counts every matching line. Mode "fn" (round 4)
    # is for the two FILE-SCOPE functions and counts DEFINITIONS at ANY depth
    # (so a twin wrapped in `extern "C" { }` or a namespace is counted, and so
    # is the only definition when it is wrapped that way): a `void NAME(` or a
    # line-final `void NAME` signature, or a line that STARTS with `NAME(`
    # under a line that ends in a bare `void` return type (round 5: calling-
    # convention tokens and __attribute__((...)) may follow `void`, `::NAME`
    # and `auto` count) -- in each case only when the first `{` after the name
    # comes before the first `;` (a forward declaration, even one split over
    # lines, is not a definition). A CALL of the function (a wrapper's body, a
    # macro, a lambda) is never counted. Round 3's depth-0 name match counted
    # callers as definitions and missed a twin inside a braced block; this
    # replaces it.
    local dlabel dmode dre dn
    while IFS='|' read -r dlabel dmode dre; do
        [ -n "$dlabel" ] || continue
        if [ "$dmode" = "def" ]; then
            dn="$(count_defs "$dre")"
        elif [ "$dmode" = "fn" ]; then
            dn="$(printf '%s\n' "$stripped" | awk -F'\t' -v nm="$dre" "$DEFLIB"'
                function prevcode(L,   k, c) {
                    for (k = L - 1; k > 0; k--) {
                        c = code[k]; gsub(/^[ \t]+|[ \t]+$/, "", c)
                        if (c != "" && c !~ /^#/) return k
                    }
                    return 0
                }
                { code[$1] = $4; last = $1 }
                END {
                    n = 0
                    # Round 5: identifier tokens (__cdecl, WINAPI, CALLBACK)
                    # and GNU __attribute__((...)) may sit between the return
                    # type and the name; the name may be written ::NAME; and
                    # a trailing-return `auto NAME(` counts. Round 4 required
                    # `void` directly before the name and missed a
                    # `void __cdecl SignalHandler(` #ifdef twin.
                    q = "([ \t]+[A-Za-z_][A-Za-z0-9_]*|[ \t]*__attribute__[ \t]*[(][(][^;{}]*[)][)])*"
                    sig = "(^|[^A-Za-z0-9_])(void|auto)" q "([ \t]+|[ \t]*::[ \t]*)" nm "[ \t]*([(]|$)"
                    lead = "^[ \t]*(::[ \t]*)?" nm "[ \t]*[(]"
                    rt = "^[^;{}()=]*(^|[^A-Za-z0-9_])(void|auto)" q "[ \t]*$"
                    for (L = 1; L <= last; L++) {
                        c = code[L]
                        if (match(c, sig)) { if (isdef(L, RSTART + RLENGTH)) n++; continue }
                        if (c ~ lead) {
                            k = prevcode(L)
                            if (k && code[k] ~ rt && isdef(L, 1)) n++
                        }
                    }
                    print n
                }')"
        else
            dn="$(printf '%s\n' "$stripped" | awk -F'\t' -v re="$dre" '$4 ~ re' | wc -l | tr -d ' ')"
        fi
        if [ "$dn" != "1" ]; then
            echo "  FAIL[D]: $f defines $dlabel $dn time(s) (expected exactly 1). The rules read ONE"
            echo "        definition; a second (an #ifdef twin, a dead copy) would go unchecked."
            fails=1
        fi
    done <<EOF
void SignalHandler(|fn|SignalHandler
DetachLegacyNodeState(|fn|DetachLegacyNodeState
struct NodeContextShutdownGuard|def|(^|[^A-Za-z0-9_])struct[ \t]+NodeContextShutdownGuard([^A-Za-z0-9_]|$)
the node_context_shutdown_guard{ object|all|(^|[^A-Za-z0-9_])node_context_shutdown_guard[ \t]*[{]
struct MaintThreadJoiner|def|(^|[^A-Za-z0-9_])struct[ \t]+MaintThreadJoiner([^A-Za-z0-9_]|$)
the p2p_maint_joiner{ object|all|(^|[^A-Za-z0-9_])p2p_maint_joiner[ \t]*[{]
CAsyncBroadcaster async_broadcaster(|all|(^|[^A-Za-z0-9_])CAsyncBroadcaster[ \t]+async_broadcaster[ \t]*[(]
CRPCServer rpc_server(|all|(^|[^A-Za-z0-9_])CRPCServer[ \t]+rpc_server[ \t]*[(]
EOF

    # ---- the shutdown section --------------------------------------------
    local sec s_start s_end
    sec="$(printf '%s\n' "$stripped" | awk -F'\t' -v d="$D" '
        !found && $2 == d && $4 ~ /ArmWatchdog[ \t]*[(][ \t]*config[.]shutdown_timeout[ \t]*[)]/ { found = $1; next }
        found && $3 < d { print found, $1; exit }')"
    s_start="${sec% *}"; s_end="${sec#* }"
    if [ -z "$sec" ] || [ "$s_start" = "$sec" ]; then
        echo "  FAIL[SETUP]: cannot locate the normal shutdown section (ArmWatchdog(config.shutdown_timeout)"
        echo "        at try-scope depth $D, then the scope end) in $f"
        return 1
    fi

    # RULE 1
    local qs qcount Q ub
    qs="$(printf '%s\n' "$stripped" | awk -F'\t' -v a="$s_start" -v b="$s_end" -v d="$D" -v re="$S_QUIESCE" \
        '$1 > a && $1 < b && $2 == d && $4 ~ re { print $1 }')"
    qcount="$(printf '%s' "$qs" | grep -c . )"
    if [ "$qcount" != "1" ]; then
        echo "  FAIL[R1]: the shutdown section of $f has $qcount whole-statement"
        echo "        g_node_context.QuiesceAndDetach(NodeContext::DETACH_ALL); line(s) at try-scope"
        echo "        depth (expected exactly 1). Without it nothing joins the producers before the"
        echo "        frees below, and nothing detaches cooldown_tracker / sync_coordinator /"
        echo "        g_fee_estimator under cs_main (E1/E2/E3)."
        return 1
    fi
    Q="$qs"
    ub="$(unbraced_above "$Q")"
    if [ -n "$ub" ]; then
        echo "  FAIL[R1]: the DETACH_ALL quiesce at line $Q in $f is the body of an unbraced control"
        echo "        statement (line $ub does not end a statement or block): it may never run,"
        echo "        and every free below it would then run under live producers."
        fails=1
    fi
    if [ "$(pp_at "$Q")" != "0" ]; then
        echo "  FAIL[R1]: the DETACH_ALL quiesce at line $Q in $f sits inside an open #if block: the"
        echo "        compiled main may not contain it."
        fails=1
    fi

    # RULES 2 and 3: presence + position relative to Q.
    local spec label re want n bad
    while IFS='|' read -r label re want; do
        [ -n "$label" ] || continue
        n="$(printf '%s\n' "$stripped" | awk -F'\t' -v a="$s_start" -v b="$s_end" -v re="$re" \
            '$1 > a && $1 < b && $4 ~ re' | wc -l | tr -d ' ')"
        if [ "$n" = "0" ]; then
            if [ "$want" = "after" ]; then
                echo "  FAIL[R2]: cannot locate $label in the shutdown section of $f (a failure, not a skip)"
            else
                echo "  FAIL[R3]: cannot locate $label in the shutdown section of $f (a failure, not a skip)"
            fi
            fails=1; continue
        fi
        if [ "$want" = "once-before" ] && [ "$n" != "1" ]; then
            echo "  FAIL[R3]: $label appears $n times in the shutdown section of $f (expected once)"
            fails=1
        fi
        if [ "$want" = "after" ]; then
            bad="$(printf '%s\n' "$stripped" | awk -F'\t' -v a="$s_start" -v b="$s_end" -v q="$Q" -v d="$D" -v re="$re" '
                { code[$1] = $4; sd[$1] = $2; md[$1] = $3 }
                END {
                    for (t = a + 1; t < b; t++) {
                        if (code[t] !~ re) continue
                        if (t < q) { print t; continue }
                        for (k = q + 1; k < t; k++) if (md[k] < d) { print t; break }
                    }
                }')"
            if [ -n "$bad" ]; then
                echo "  FAIL[R2]: $label at line(s) $(echo $bad | tr '\n' ' ')in $f is not dominated by"
                echo "        QuiesceAndDetach(DETACH_ALL) (line $Q): it can free what a producer"
                echo "        still reads (E1/E2/E3 shape)."
                fails=1
            fi
        else
            bad="$(printf '%s\n' "$stripped" | awk -F'\t' -v a="$s_start" -v b="$s_end" -v q="$Q" -v re="$re" \
                '$1 > a && $1 < b && $4 ~ re && $1 > q { print $1 }')"
            if [ -n "$bad" ]; then
                echo "  FAIL[R3]: $label at line(s) $(echo $bad | tr '\n' ' ')in $f runs AFTER"
                echo "        QuiesceAndDetach(DETACH_ALL) (line $Q). StopProducers() cannot reach this"
                echo "        thread, and it reads fields the detach nulls or Shutdown() frees."
                fails=1
            fi
        fi
    done <<EOF
fee_estimator_owner.reset()|fee_estimator_owner[ \t]*[.][ \t]*reset[ \t]*[(]|after
ShutdownSignatureVerifier()|ShutdownSignatureVerifier[ \t]*[(]|after
g_node_context.Shutdown()|g_node_context[.]Shutdown[ \t]*[(]|after
connman->StopNodes()|connman[ \t]*->[ \t]*StopNodes[ \t]*[(]|after
DFMP::ShutdownDFMP(|DFMP::ShutdownDFMP[ \t]*[(]|after
ReleaseNodeIndexes()|ReleaseNodeIndexes[ \t]*[(]|after
utxo_set.Close()|utxo_set[ \t]*[.][ \t]*Close[ \t]*[(]|after
blockchain.Close()|blockchain[ \t]*[.][ \t]*Close[ \t]*[(]|after
delete g_tx_relay_manager|delete[ \t]*[(]?[ \t]*g_tx_relay_manager|after
delete Dilithion::g_chainParams|delete[ \t]*[(]?[ \t]*(::)?Dilithion::g_chainParams|after
p2p_maint_thread.join()|p2p_maint_thread[ \t]*[.][ \t]*join[ \t]*[(]|once-before
cached_stats.Stop()|cached_stats[ \t]*[.][ \t]*Stop[ \t]*[(]|before
integrity_monitor->Stop()|integrity_monitor[ \t]*->[ \t]*Stop[ \t]*[(]|before
rpc_server.Stop()|rpc_server[ \t]*[.][ \t]*Stop[ \t]*[(]|before
http_server.Stop()|http_server[ \t]*[.][ \t]*Stop[ \t]*[(]|before
connman->StopThreads()|connman[ \t]*->[ \t]*StopThreads[ \t]*[(]|before
EOF

    # RULE 2b: no free of the named shapes before the quiesce.
    local early_free
    early_free="$(printf '%s\n' "$stripped" | awk -F'\t' -v a="$s_start" -v q="$Q" "$JOINLIB"'
        { code[$1] = $4; last = $1 }
        END {
            for (t = a + 1; t < q; t++) {
                c = joined(t)
                if (c ~ /g_node_context[.][A-Za-z_]+[ \t]*[.][ \t]*(reset|release)[ \t]*[(]/) { print t; continue }
                if (c ~ /g_node_context[.][A-Za-z_]+[ \t]*=[ \t]*(nullptr|NULL|0)([^A-Za-z0-9_x]|$)/) { print t; continue }
                if (c ~ /(^|[^A-Za-z0-9_])delete([ \t]|[[(])/) { print t; continue }
            }
        }')"
    if [ -n "$early_free" ]; then
        echo "  FAIL[R2b]: a free at line(s) $(echo $early_free | tr '\n' ' ')in $f runs BEFORE"
        echo "        QuiesceAndDetach(DETACH_ALL) (line $Q) -- a g_node_context member reset/nulled"
        echo "        or a delete while producers may still read it."
        fails=1
    fi

    # RULE 3a: each holder stop is a PINNED statement (not a copy in a dead
    # block or a lambda) -- before the quiesce, and the CNode free after it.
    local pj pr ph pt pn pst pim
    pj="$(first_pinned "$S_JOIN" "$G_JOIN" "$s_start" "$Q")"
    pst="$(first_pinned "$S_STATS" "" "$s_start" "$Q")"
    pim="$(first_pinned "$S_INTEG" "$G_INTEG" "$s_start" "$Q")"
    pr="$(first_pinned "$S_RPC" "" "$s_start" "$Q")"
    ph="$(first_pinned "$S_HTTP" "" "$s_start" "$Q")"
    pt="$(first_pinned "$S_THREADS" "$G_CONN" "$s_start" "$Q")"
    pn="$(first_pinned "$S_NODES" "$G_CONN" "$Q" "$s_end")"
    local plab pval
    while IFS='|' read -r plab pval; do
        [ -n "$plab" ] || continue
        if [ "$pval" = "0" ]; then
            echo "  FAIL[R3a]: $f has no PINNED $plab in its shutdown section: every copy is"
            echo "        nested (a dead block, a lambda, an early-exit branch), inside #if, or not"
            echo "        a whole statement -- so nothing shows it runs on the normal path."
            fails=1
        fi
    done <<EOF
p2p_maint_thread.join() before the quiesce|$pj
cached_stats.Stop() before the quiesce|$pst
integrity_monitor->Stop() before the quiesce|$pim
rpc_server.Stop() before the quiesce|$pr
http_server.Stop() before the quiesce|$ph
g_node_context.connman->StopThreads() before the quiesce|$pt
g_node_context.connman->StopNodes() after the quiesce|$pn
EOF

    # RULE 3b: the normal path's CNode-holder order (E2), over pinned statements.
    if ! { [ "$pj" -gt 0 ] && [ "$pj" -lt "$pr" ] && [ "$pr" -lt "$pt" ] && [ "$ph" -gt 0 ] && [ "$ph" -lt "$pt" ] && [ "$pt" -lt "$Q" ] && [ "$Q" -lt "$pn" ]; }; then
        echo "  FAIL[R3b]: the normal shutdown path of $f is not ordered p2p_maint_thread.join() ($pj) <"
        echo "        rpc_server.Stop() ($pr) and http_server.Stop() ($ph) < connman->StopThreads() ($pt)"
        echo "        < the quiesce ($Q) < connman->StopNodes() ($pn), over pinned statements (0 = none):"
        echo "        a CNode* holder (the maintenance thread, an RPC worker, the broadcaster) could"
        echo "        still run when the CNodes are freed, or RPC/HTTP outlive the net threads (E2;"
        echo "        Bitcoin Core's order)."
        fails=1
    fi

    # RULE 4: no bare write to a pointer QuiesceAndDetach() owns.
    local bare
    # A write wrapped after its `=` is read with the next line (joined(),
    # round 3): the value on the continuation line is what is checked.
    bare="$(printf '%s\n' "$stripped" | awk -F'\t' "$JOINLIB"'
        { code[$1] = $4; last = $1 }
        END {
            for (L = 1; L <= last; L++) {
                c = joined(L)
                if (c ~ /g_node_context[.](cooldown_tracker|ibd_coordinator|vdf_miner|peer_mik_tracker|miner|rpc_server|http_server|async_broadcaster|wallet|message_processor)[ \t]*=[ \t]*(nullptr|NULL|0)([^A-Za-z0-9_x]|$)/) { print L; continue }
                if (c ~ /(^|[^A-Za-z0-9_])g_fee_estimator[ \t]*=[ \t]*(nullptr|NULL|0)([^A-Za-z0-9_x]|$)/) { print L; continue }
                if (c ~ /g_node_context[.]sync_coordinator[ \t]*[.][ \t]*(reset|release|swap)[ \t]*[(]/) { print L; continue }
                if (c ~ /std::move[ \t]*[(][ \t]*g_node_context[.]sync_coordinator[ \t]*[)]/) { print L; continue }
                t = c; flagged = 0
                while (match(t, /g_node_context[.]sync_coordinator[ \t]*=[^=]/)) {
                    rest = substr(t, RSTART + RLENGTH - 1)
                    if (rest !~ /^[ \t]*(::)?std::make_unique[ \t]*</) { flagged = 1; break }
                    t = substr(t, RSTART + RLENGTH)
                }
                if (flagged) print L
            }
        }')"
    if [ -n "$bare" ]; then
        echo "  FAIL[R4]: a bare write at line(s) $(echo $bare | tr '\n' ' ')in $f to a pointer that"
        echo "        QuiesceAndDetach() owns (cooldown_tracker / ibd_coordinator / sync_coordinator /"
        echo "        g_fee_estimator / wallet / message_processor / a producer handle). Nulling one"
        echo "        of those without first joining the producers and without cs_main is exactly"
        echo "        E1/E2/E3."
        fails=1
    fi

    # RULE 4b: the GLOBAL copies the detach also owns -- g_message_processor,
    # g_async_broadcaster, g_node_state.{wallet,rpc_server,http_server,miner} --
    # may be nulled only by DetachLegacyNodeState (inside the detach; rule 10
    # pins that its body holds nothing else), in their file-scope definition,
    # or in the shutdown section dominated by the quiesce.
    local bare_g leg_range leg_a leg_b
    leg_range="$(fn_range '^[ \t]*static[ \t]+void[ \t]+DetachLegacyNodeState[ \t]*[(][ \t]*unsigned')"
    leg_a="${leg_range% *}"; leg_b="${leg_range#* }"
    [ -n "$leg_range" ] || { leg_a=0; leg_b=0; }
    bare_g="$(printf '%s\n' "$stripped" | awk -F'\t' -v q="$Q" -v b="$s_end" -v d="$D" -v la="$leg_a" -v lb="$leg_b" "$JOINLIB"'
        { code[$1] = $4; sd[$1] = $2; md[$1] = $3; last = $1 }
        END {
            for (t = 1; t <= last; t++) {
                c = joined(t)
                if (t >= la && t <= lb) continue   # DetachLegacyNodeState, first to last line
                hit = 0
                if (c ~ /(^|[^A-Za-z0-9_])g_message_processor[ \t]*[.][ \t]*store[ \t]*[(][ \t]*(nullptr|NULL|0)[ \t]*[,)]/) hit = 1
                if (c ~ /(^|[^A-Za-z0-9_.])g_message_processor[ \t]*=[ \t]*(nullptr|NULL|0)([^A-Za-z0-9_x]|$)/) hit = 1
                if (c ~ /(^|[^A-Za-z0-9_.])g_async_broadcaster[ \t]*=[ \t]*(nullptr|NULL|0)([^A-Za-z0-9_x]|$)/) hit = 1
                if (c ~ /g_node_state[.](wallet|rpc_server|http_server|miner)[ \t]*=[ \t]*(nullptr|NULL|0)([^A-Za-z0-9_x]|$)/) hit = 1
                if (!hit) continue
                # The file-scope definition: a line wholly at depth 0 with no
                # brace on it. A one-line function body (`void f() { x =
                # nullptr; }`) starts at depth 0 too, but is NOT file scope
                # (round 3).
                if (sd[t] == 0 && md[t] == 0 && code[t] !~ /[{}]/) continue
                if (t > q && t < b) {             # dominated by the quiesce?
                    ok = 1
                    for (k = q + 1; k < t; k++) if (md[k] < d) { ok = 0; break }
                    if (ok) continue
                }
                print t
            }
        }')"
    if [ -n "$bare_g" ]; then
        echo "  FAIL[R4b]: a bare null at line(s) $(echo $bare_g | tr '\n' ' ')in $f of a global copy the"
        echo "        detach owns (g_message_processor / g_async_broadcaster / g_node_state.<ptr>),"
        echo "        outside DetachLegacyNodeState and not dominated by the quiesce: a producer can"
        echo "        read it null (or its local dangle) mid-flight."
        fails=1
    fi

    # RULE 5: a guard after every listed local.
    local strict_g='^[ \t]*NodeQuiesceGuard[ \t]+[A-Za-z_][A-Za-z0-9_]*[ \t]*[{][ \t]*NodeContext::DETACH_[A-Z_]+[ \t]*[}][ \t]*;[ \t]*$'
    local loose_g='NodeQuiesceGuard[ \t]+[A-Za-z_]'
    local nstrict nloose
    nstrict="$(printf '%s\n' "$stripped" | awk -F'\t' -v re="$strict_g" -v d="$D" '$4 ~ re && $2 == d' | wc -l | tr -d ' ')"
    nloose="$(printf '%s\n' "$stripped" | awk -F'\t' -v re="$loose_g" '$4 ~ re' | wc -l | tr -d ' ')"
    if [ "$nloose" != "$nstrict" ]; then
        echo "  FAIL[R5]: $f declares $((nloose - nstrict)) NodeQuiesceGuard(s) in a shape this check"
        echo "        REFUSES to certify (not a whole statement at try-scope depth: nested,"
        echo "        conditional, static, or sharing its line). A guard destroyed at the end of"
        echo "        a nested block quiesces nothing when its local dies."
        fails=1
    fi
    local gl
    for gl in $(printf '%s\n' "$stripped" | awk -F'\t' -v re="$strict_g" -v d="$D" '$4 ~ re && $2 == d { print $1 }'); do
        ub="$(unbraced_above "$gl")"
        if [ -n "$ub" ]; then
            echo "  FAIL[R5]: the NodeQuiesceGuard at line $gl in $f is the body of an unbraced control"
            echo "        statement (line $ub): it would be destroyed at once, not when its local dies."
            fails=1
        fi
        if [ "$(pp_at "$gl")" != "0" ]; then
            echo "  FAIL[R5]: the NodeQuiesceGuard at line $gl in $f sits inside an open #if block: the"
            echo "        compiled main may not declare it."
            fails=1
        fi
    done
    local locals_list all_decl_re
    locals_list="$(profile_locals "$prof")"
    all_decl_re="$(printf '%s\n' "$locals_list" | cut -d'|' -f2 | paste -sd'|' -)"
    local lab dre tok res
    while IFS='|' read -r lab dre tok; do
        [ -n "$lab" ] || continue
        res="$(printf '%s\n' "$stripped" | awk -F'\t' -v dre="$dre" -v all="($all_decl_re)" -v g="$strict_g" -v d="$D" -v tok="$tok" '
            { code[$1] = $4; sd[$1] = $2; md[$1] = $3; last = $1 }
            END {
                decl = 0
                for (i = 1; i <= last; i++) if (code[i] ~ dre && sd[i] == d) { decl = i; break }
                if (!decl) { print "NODECL"; exit }
                for (i = decl + 1; i <= last; i++) {
                    if (md[i] < d) { print "DIP " i; exit }
                    if (code[i] ~ g && sd[i] == d) {
                        t = code[i]; sub(/^.*NodeContext::/, "", t); sub(/[ \t]*[}].*$/, "", t)
                        if (t != tok) { print "TOKEN " i " " t; exit }
                        print "OK " i; exit
                    }
                    if (code[i] ~ /(^|[^A-Za-z0-9_])(return|throw)([^A-Za-z0-9_]|$)/) { print "EXIT " i; exit }
                    if (code[i] ~ all) { print "NEXTLOCAL " i; exit }
                }
                print "NOGUARD"
            }')"
        case "$res" in
            OK*) ;;
            NODECL)
                echo "  FAIL[R5]: cannot locate the declaration of \`$lab\` at try-scope depth in $f"
                echo "        (a failure, not a skip: the list and the main disagree)"
                fails=1 ;;
            NOGUARD|DIP*)
                echo "  FAIL[R5]: \`$lab\` in $f has no NodeQuiesceGuard after it in its own scope ($res)."
                echo "        On an early return or exception it is destroyed with producers running."
                fails=1 ;;
            TOKEN*)
                echo "  FAIL[R5]: the guard after \`$lab\` in $f detaches ${res##* } (line $(echo "$res" | cut -d' ' -f2)), expected $tok."
                fails=1 ;;
            EXIT*)
                echo "  FAIL[R5]: a return/throw at line ${res#* } in $f sits between \`$lab\` and its"
                echo "        NodeQuiesceGuard: that exit destroys it with producers running."
                fails=1 ;;
            NEXTLOCAL*)
                echo "  FAIL[R5]: another producer-read local is declared at line ${res#* } in $f before"
                echo "        \`$lab\` has its NodeQuiesceGuard -- each local needs its own, right after it."
                fails=1 ;;
        esac
    done <<EOF
$locals_list
EOF

    # RULE 6: publications.
    local pub
    while IFS= read -r pub; do
        [ -n "$pub" ] || continue
        n="$(printf '%s\n' "$stripped" | awk -F'\t' -v p="$pub" -v d="$D" '
            { re = "^[ \t]*g_node_context[.]" p "[ \t]*=[ \t]*&[ \t]*" p "[ \t]*;[ \t]*$" }
            $2 == d && $4 ~ re' | wc -l | tr -d ' ')"
        if [ "$n" = "0" ]; then
            echo "  FAIL[R6]: $f does not publish \`g_node_context.$pub = &$pub;\` at try-scope depth."
            echo "        StopProducers() reaches that producer ONLY through it, so no quiesce --"
            echo "        normal path or guard -- would stop it."
            fails=1
        fi
    done <<EOF
$(profile_publications "$prof")
EOF
    local known unlisted
    known="$(printf '%s\n' "$locals_list" | cut -d'|' -f1 | paste -sd' ' -)"
    unlisted="$(printf '%s\n' "$stripped" | awk -F'\t' -v known=" $known " '
        {
            if (match($4, /g_node_context[.](vdf_miner|miner|rpc_server|http_server|async_broadcaster|cooldown_tracker|peer_mik_tracker|wallet|message_processor|ibd_coordinator)[ \t]*=[ \t]*&[ \t]*[A-Za-z_][A-Za-z0-9_]*/)) {
                s = substr($4, RSTART, RLENGTH); sub(/^.*&[ \t]*/, "", s)
                if (index(known, " " s " ") == 0) print $1 ":" s
            }
        }')"
    if [ -n "$unlisted" ]; then
        echo "  FAIL[R6]: $f publishes a local into g_node_context that has no NodeQuiesceGuard rule:"
        echo "        $(echo $unlisted | tr '\n' ' ')-- add it to profile_locals with its guard."
        fails=1
    fi

    # RULE 7: SignalHandler is flag stores only (E3).
    local shb shv
    shb="$(fn_body '(^|[^A-Za-z0-9_])void[ \t]+SignalHandler[ \t]*[(][ \t]*int')"
    if [ "$shb" = "NOFN" ]; then
        echo "  FAIL[R7]: cannot locate \`void SignalHandler(int\` in $f (a failure, not a skip)"
        fails=1
    else
        shv="$(printf '%s\n' "$shb" | awk '
            {
                body = $0
                gsub(/[{}]/, " ", body)
                np = split(body, parts, ";")
                flag = 0; bad = ""
                for (k = 1; k <= np; k++) {
                    p = parts[k]; gsub(/^[ \t]+|[ \t]+$/, "", p)
                    if (p == "") continue
                    if (p ~ /^g_node_state[.]running[ \t]*=[ \t]*false$/) { flag = 1; continue }
                    if (p ~ /^g_shutdown_signal[ \t]*=[ \t]*[A-Za-z_][A-Za-z0-9_]*$/) continue
                    bad = bad " [" p "]"
                }
                if (bad != "") print "BAD" bad
                else if (!flag) print "NOFLAG"
                else print "OK"
            }')"
        case "$shv" in
            OK) ;;
            NOFLAG)
                echo "  FAIL[R7]: SignalHandler in $f never stores g_node_state.running = false: a signal"
                echo "        would not request shutdown."
                fails=1 ;;
            *)
                echo "  FAIL[R7]: SignalHandler in $f does more than store flags:${shv#BAD}"
                echo "        It may only store g_node_state.running = false (and g_shutdown_signal)."
                echo "        A call from a POSIX signal handler -- LogPrintf, std::cout, a Stop() --"
                echo "        can deadlock on a lock the interrupted thread holds, before shutdown is"
                echo "        requested (E3), or race main's own Stop() (E5)."
                fails=1 ;;
        esac
    fi

    # RULE 8: early-exit g_chainParams deletes after the producers start.
    # For each delete, scan back for a pinned StopProducers() / quiesce at the
    # delete's depth or shallower with NO dip below ITS OWN depth (rd) in
    # between -- a dip means its block closed before the delete, i.e. it sat
    # in an earlier branch and does not dominate. (Round 2 asked for this to
    # be made explicit: rd is set per candidate, never inherited.)
    local qstart tend early
    qstart="$(printf '%s\n' "$stripped" | awk -F'\t' '$4 ~ /validation_queue[ \t]*->[ \t]*Start[ \t]*[(]/ { print $1; exit }')"
    tend="$(printf '%s\n' "$stripped" | awk -F'\t' -v a="${bc% *}" -v d="$D" '$1 > a && $3 < d { print $1; exit }')"
    if [ -z "$qstart" ] || [ -z "$tend" ]; then
        echo "  FAIL[R8]: cannot locate the validation queue Start() or the try-scope end in $f"
        echo "        (a failure, not a skip)"
        fails=1
    else
        early="$(printf '%s\n' "$stripped" | awk -F'\t' -v a="$qstart" -v b="$tend" -v s1="$S_STOPPROD" -v s2="$S_QUIESCE" "$AWKLIB$JOINLIB$LOADREC"'
            END {
                for (t = a + 1; t < b; t++) {
                    # joined(): `delete(` / `Dilithion::g_chainParams);` and
                    # `delete` / `Dilithion::g_chainParams;` are one delete (round 4).
                    if (joined(t) !~ /(^|[^A-Za-z0-9_])delete[ \t]*[(]?[ \t]*(::)?Dilithion::g_chainParams/) continue
                    ok = 0
                    for (r = t - 1; r > a && !ok; r--) {
                        # Fail closed: stop at a goto statement or a case /
                        # default label (a StopProducers() in another case
                        # of the same switch does not dominate).
                        if (code[r] ~ /(^|[^A-Za-z0-9_])goto[ \t]/) break
                        if (code[r] ~ /^[ \t]*case[ \t][^:]*:/) break
                        if (code[r] ~ /^[ \t]*default[ \t]*:/) break
                        rd = sd[r]
                        if (rd > sd[t]) continue
                        if (code[r] !~ s1 && code[r] !~ s2) continue
                        if (pp[r] > 0 || !braced_above(r)) continue
                        dipped = 0
                        for (k = r + 1; k < t; k++) if (md[k] < rd) { dipped = 1; break }
                        if (!dipped) ok = 1
                    }
                    if (!ok) print t
                }
            }')"
        if [ -n "$early" ]; then
            echo "  FAIL[R8]: delete Dilithion::g_chainParams at line(s) $(echo $early | tr '\n' ' ')in $f runs"
            echo "        after the producers started but is not dominated by a pinned"
            echo "        g_node_context.StopProducers(); -- the scope-exit guards run only AFTER"
            echo "        this delete, so a live producer can read the freed params. (A StopProducers()"
            echo "        in an earlier closed branch, behind an unbraced if/else/for, or inside #if"
            echo "        does not count.)"
            fails=1
        fi
    fi

    # RULE 9: the unwind layout (E2) -- the CNode free is declared first.
    local sg sgs holder hl gfirst
    sg="$(printf '%s\n' "$stripped" | awk -F'\t' -v d="$D" '$3 == d && $4 ~ /^[ \t]*[}][ \t]*node_context_shutdown_guard[ \t]*[{]/ { print $1; exit }')"
    sgs="$(printf '%s\n' "$stripped" | awk -F'\t' '$4 ~ /(^|[^A-Za-z0-9_])struct[ \t]+NodeContextShutdownGuard([^A-Za-z0-9_]|$)/ && $4 !~ /;[ \t]*$/ { print $1; exit }')"
    if [ -z "$sg" ] || [ -z "$sgs" ] || [ "$sgs" -gt "$sg" ]; then
        echo "  FAIL[R9]: cannot locate the \`struct NodeContextShutdownGuard\` ... \`} node_context_shutdown_guard{...};\`"
        echo "        object at try-scope depth in $f (a failure, not a skip): nothing frees the"
        echo "        CNodes on an unwind AFTER the CNode* holders die."
        fails=1
        sg=""; sgs=""
    else
        while IFS='|' read -r holder re; do
            [ -n "$holder" ] || continue
            hl="$(printf '%s\n' "$stripped" | awk -F'\t' -v d="$D" -v re="$re" '$3 == d && $4 ~ re { print $1; exit }')"
            if [ -z "$hl" ]; then
                echo "  FAIL[R9]: cannot locate $holder at try-scope depth in $f (a failure, not a skip)"
                fails=1
            elif [ "$hl" -lt "$sg" ]; then
                echo "  FAIL[R9]: $holder (line $hl) is declared BEFORE node_context_shutdown_guard (line $sg)"
                echo "        in $f: on an unwind it is destroyed AFTER the CNodes are freed, while it"
                echo "        still holds CNode* (E2)."
                fails=1
            fi
        done <<EOF
CAsyncBroadcaster async_broadcaster|^[ \t]*CAsyncBroadcaster[ \t]+async_broadcaster[ \t]*[(]
the p2p_maint_joiner object|^[ \t]*[}][ \t]*p2p_maint_joiner[ \t]*[{]
CRPCServer rpc_server|^[ \t]*CRPCServer[ \t]+rpc_server[ \t]*[(]
EOF
        gfirst="$(printf '%s\n' "$stripped" | awk -F'\t' -v re="$loose_g" '$4 ~ re { print $1; exit }')"
        if [ -n "$gfirst" ] && [ "$gfirst" -lt "$sg" ]; then
            echo "  FAIL[R9]: a NodeQuiesceGuard (line $gfirst) is declared before node_context_shutdown_guard"
            echo "        (line $sg) in $f: it would run after the CNode free on an unwind."
            fails=1
        fi
    fi
    # RULE 9b: every CNode-free entry point.
    local nfree
    nfree="$(printf '%s\n' "$stripped" | awk -F'\t' -v q="$Q" -v b="$s_end" -v d="$D" -v ga="${sgs:-0}" -v gb="${sg:-0}" "$JOINLIB"'
        { code[$1] = $4; md[$1] = $3; last = $1 }
        END {
            for (t = 1; t <= last; t++) {
                c = joined(t); hit = 0; is_shutdown = 0
                if (c ~ /connman[ \t]*([.][ \t]*get[ \t]*[(][ \t]*[)][ \t]*)?->[ \t]*(Stop|StopNodes)[ \t]*[(]/) hit = 1
                if (c ~ /connman[ \t]*[.][ \t]*(reset|release|swap)[ \t]*[(]/) hit = 1
                if (c ~ /g_node_context[.]connman[ \t]*=[ \t]*(nullptr|NULL|0)([^A-Za-z0-9_x]|$)/) hit = 1
                if (c ~ /std::move[ \t]*[(][ \t]*g_node_context[.]connman[ \t]*[)]/) hit = 1
                if (c ~ /g_node_context[.]Reset[ \t]*[(]/) hit = 1
                if (c ~ /g_node_context[.]Shutdown[ \t]*[(]/) { hit = 1; is_shutdown = 1 }
                if (!hit) continue
                if (is_shutdown && t > ga && t < gb) continue   # ~NodeContextShutdownGuard
                if (t <= q || t >= b) { print t; continue }
                for (k = q + 1; k < t; k++) if (md[k] < d) { print t; break }
            }
        }')"
    if [ -n "$nfree" ]; then
        echo "  FAIL[R9b]: a CNode free (connman Stop/StopNodes/reset/release/null/move-out, or"
        echo "        g_node_context.Shutdown()/Reset()) at line(s) $(echo $nfree | tr '\n' ' ')in $f is not in the"
        echo "        shutdown section dominated by the quiesce (line $Q), nor the unwind guard's own"
        echo "        Shutdown(): a CNode* holder may still be running there (E2)."
        fails=1
    fi

    # RULE 10: the node-main policy (E1/E5/E6) and the legacy-copy detach.
    local ad_re='^[ \t]*g_node_context[.]AdoptNodeMainShutdownPolicy[ \t]*[(][ \t]*config[.]shutdown_timeout[ \t]*,[ \t]*&[ \t]*DetachLegacyNodeState[ \t]*[)][ \t]*;[ \t]*$'
    local ads adn adl spfirst
    ads="$(printf '%s\n' "$stripped" | awk -F'\t' -v re="$ad_re" -v d="$D" '$4 ~ re && $2 == d { print $1 }')"
    adn="$(printf '%s' "$ads" | grep -c .)"
    if [ "$adn" != "1" ]; then
        echo "  FAIL[R10]: $f has $adn whole-statement g_node_context.AdoptNodeMainShutdownPolicy("
        echo "        config.shutdown_timeout, &DetachLegacyNodeState); line(s) at try-scope depth"
        echo "        (expected exactly 1): without it an unwind's joins run with no watchdog (E1), a"
        echo "        failed stop returns to a caller that frees (E5), and the legacy copies dangle (E6)."
        fails=1
    else
        adl="$ads"
        ub="$(unbraced_above "$adl")"
        if [ -n "$ub" ]; then
            echo "  FAIL[R10]: AdoptNodeMainShutdownPolicy at line $adl in $f is the body of an unbraced"
            echo "        control statement (line $ub)."
            fails=1
        fi
        if [ "$(pp_at "$adl")" != "0" ]; then
            echo "  FAIL[R10]: AdoptNodeMainShutdownPolicy at line $adl in $f sits inside an open #if block."
            fails=1
        fi
        if [ -n "$sg" ] && [ "$adl" -lt "$sg" ]; then
            echo "  FAIL[R10]: AdoptNodeMainShutdownPolicy (line $adl) precedes node_context_shutdown_guard"
            echo "        (line $sg) in $f."
            fails=1
        fi
        gfirst="$(printf '%s\n' "$stripped" | awk -F'\t' -v re="$loose_g" '$4 ~ re { print $1; exit }')"
        spfirst="$(printf '%s\n' "$stripped" | awk -F'\t' '$4 ~ /g_node_context[.]StopProducers[ \t]*[(]/ { print $1; exit }')"
        if { [ -n "$gfirst" ] && [ "$gfirst" -lt "$adl" ]; } || { [ -n "$spfirst" ] && [ "$spfirst" -lt "$adl" ]; }; then
            echo "  FAIL[R10]: AdoptNodeMainShutdownPolicy (line $adl) in $f comes after the first"
            echo "        NodeQuiesceGuard (${gfirst:-none}) or StopProducers() (${spfirst:-none}): an early"
            echo "        exit before it runs its joins unbounded and frees over a failed stop."
            fails=1
        fi
    fi
    local lsig lparam lb lclauses target tokn
    lsig="$(printf '%s\n' "$stripped" | awk -F'\t' '$4 ~ /^[ \t]*static[ \t]+void[ \t]+DetachLegacyNodeState[ \t]*[(][ \t]*unsigned[ \t]+[A-Za-z_][A-Za-z0-9_]*[ \t]*[)]/ && $4 !~ /;[ \t]*$/ { print $4; exit }')"
    lparam="$(printf '%s\n' "$lsig" | sed -n 's/.*DetachLegacyNodeState[[:space:]]*([[:space:]]*unsigned[[:space:]]\{1,\}\([A-Za-z_][A-Za-z0-9_]*\)[[:space:]]*).*/\1/p')"
    lb="$(fn_body '^[ \t]*static[ \t]+void[ \t]+DetachLegacyNodeState[ \t]*[(][ \t]*unsigned')"
    if [ "$lb" = "NOFN" ] || [ -z "$lparam" ]; then
        echo "  FAIL[R10]: cannot locate \`static void DetachLegacyNodeState(unsigned <param>)\` in $f"
        fails=1
    else
        # Parse the body into clauses; anything that is not one is BAD.
        lclauses="$(printf '%s\n' "$lb" | awk -v P="$lparam" '
            {
                s = $0; gsub(/^[ \t]+|[ \t]+$/, "", s); out = ""
                while (s != "") {
                    if (!match(s, /^if[ \t]*[(][ \t]*[A-Za-z_][A-Za-z0-9_]*[ \t]*&[ \t]*NodeContext::DETACH_[A-Z_]+[ \t]*[)][ \t]*/)) { print "BAD " s; exit }
                    head = substr(s, 1, RLENGTH); s = substr(s, RLENGTH + 1)
                    p = head; sub(/^if[ \t]*[(][ \t]*/, "", p); sub(/[ \t]*&.*$/, "", p)
                    if (p != P) { print "BAD param " p; exit }
                    tk = head; sub(/^.*NodeContext::/, "", tk); sub(/[ \t]*[)][ \t]*$/, "", tk)
                    braced = 0
                    if (substr(s, 1, 1) == "{") { braced = 1; s = substr(s, 2); sub(/^[ \t]+/, "", s) }
                    if (!match(s, /^(g_node_state[.](rpc_server|http_server|miner|wallet)|g_async_broadcaster)[ \t]*=[ \t]*nullptr[ \t]*;[ \t]*/)) { print "BAD " s; exit }
                    tg = substr(s, 1, RLENGTH); s = substr(s, RLENGTH + 1); sub(/[ \t]*=.*$/, "", tg)
                    if (braced) {
                        if (substr(s, 1, 1) != "}") { print "BAD " s; exit }
                        s = substr(s, 2); sub(/^[ \t]+/, "", s)
                    }
                    out = out " " tg "=" tk
                }
                print "OK" out
            }')"
        case "$lclauses" in
            OK*) ;;
            *)
                echo "  FAIL[R10]: DetachLegacyNodeState in $f holds something other than"
                echo "        \`if ($lparam & NodeContext::DETACH_<X>) <copy> = nullptr;\` clauses (${lclauses#BAD }):"
                echo "        a guarded null behind another condition, or any other statement, is not a detach."
                fails=1; lclauses="" ;;
        esac
        if [ -n "$lclauses" ]; then
            for target in $(printf '%s\n' "$stripped" | awk -F'\t' '
                {
                    if (match($4, /g_node_state[.](rpc_server|http_server|miner|wallet)[ \t]*=[ \t]*&/)) {
                        s = substr($4, RSTART, RLENGTH); sub(/[ \t]*=.*$/, "", s); print s
                    }
                    if ($4 ~ /(^|[^A-Za-z0-9_])g_async_broadcaster[ \t]*=[ \t]*&/) print "g_async_broadcaster"
                }' | sort -u); do
                tokn="$(legacy_token "$target")"
                case " ${lclauses#OK} " in
                    *" $target=$tokn "*) ;;
                    *)
                        echo "  FAIL[R10]: $f publishes $target but DetachLegacyNodeState does not null it under"
                        echo "        NodeContext::$tokn: that legacy copy outlives its local (E6)."
                        fails=1 ;;
                esac
            done
        fi
    fi
    return $fails
}

if [ "${1:-}" = "--self-test" ]; then
    tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT INT TERM
    fails=0
    # --- fixture building blocks (profile "fixture": async_broadcaster,
    # wallet, cooldown_tracker, rpc_server; rpc_server published) ---
    sig_ok='void SignalHandler(int signal) {\n    g_shutdown_signal = signal;\n    g_node_state.running = false;\n}\n'
    legacy='CAsyncBroadcaster* g_async_broadcaster = nullptr;\nstatic void DetachLegacyNodeState(unsigned fields) noexcept {\n    if (fields & NodeContext::DETACH_RPC_SERVER) g_node_state.rpc_server = nullptr;\n    if (fields & NodeContext::DETACH_WALLET) g_node_state.wallet = nullptr;\n    if (fields & NodeContext::DETACH_ASYNC_BROADCASTER) g_async_broadcaster = nullptr;\n}\n'
    head='int main() {\n    try {\n        CBlockchainDB blockchain;\n        CUTXOSet utxo_set;\n'
    sdg='        struct NodeContextShutdownGuard {\n            int t;\n            ~NodeContextShutdownGuard() { g_node_context.Shutdown(); }\n        } node_context_shutdown_guard{config.shutdown_timeout};\n'
    adopt='        g_node_context.AdoptNodeMainShutdownPolicy(config.shutdown_timeout, &DetachLegacyNodeState);\n'
    qstart='        g_node_context.validation_queue->Start();\n'
    bcast='        CAsyncBroadcaster async_broadcaster(g_node_context.connman.get());\n        g_async_broadcaster = &async_broadcaster;\n        g_node_context.async_broadcaster = &async_broadcaster;\n        NodeQuiesceGuard quiesce_async_broadcaster{NodeContext::DETACH_ASYNC_BROADCASTER};\n'
    ct='        CCooldownTracker cooldown_tracker(5);\n        g_node_context.cooldown_tracker = &cooldown_tracker;\n        NodeQuiesceGuard quiesce_cooldown_tracker{NodeContext::DETACH_COOLDOWN_TRACKER};\n'
    wal='        CWallet wallet;\n        g_node_state.wallet = &wallet;\n        NodeQuiesceGuard quiesce_wallet{NodeContext::DETACH_WALLET};\n'
    maint='        std::thread p2p_maint_thread;\n        struct MaintThreadJoiner {\n            std::thread& t;\n            ~MaintThreadJoiner() { if (t.joinable()) t.join(); }\n        } p2p_maint_joiner{p2p_maint_thread};\n'
    rpc='        CRPCServer rpc_server(8332);\n        g_node_state.rpc_server = &rpc_server;\n        g_node_context.rpc_server = &rpc_server;\n        NodeQuiesceGuard quiesce_rpc_server{NodeContext::DETACH_RPC_SERVER};\n'
    loop='        while (g_node_state.running) { Tick(); }\n'
    arm='        Dilithion::ShutdownProgress::ArmWatchdog(config.shutdown_timeout);\n'
    j_ok='        if (p2p_maint_thread.joinable()) {\n            p2p_maint_thread.join();\n        }\n'
    st_ok='        if (g_node_context.connman) {\n            g_node_context.connman->StopThreads();\n        }\n'
    im_ok='        if (integrity_monitor) {\n            integrity_monitor->Stop();\n        }\n'
    sd_body="$j_ok"'        rpc_server.Stop();\n        http_server.Stop();\n        cached_stats.Stop();\n'"$st_ok$im_ok"
    sd_pre="$arm$sd_body"
    q='        g_node_context.QuiesceAndDetach(NodeContext::DETACH_ALL);\n'
    sd_post='        if (g_node_context.connman) {\n            g_node_context.connman->StopNodes();\n        }\n        if (fee_estimator_owner) {\n            fee_estimator_owner.reset();\n        }\n        ShutdownSignatureVerifier();\n        g_node_context.Shutdown();\n        g_message_processor.store(nullptr);\n        delete g_tx_relay_manager.load();\n        DFMP::ShutdownDFMP(d, h);\n        ReleaseNodeIndexes();\n        utxo_set.Close();\n        blockchain.Close();\n        delete Dilithion::g_chainParams;\n'
    tail='    } catch (...) {\n        ReleaseNodeIndexes();\n        return 1;\n    }\n    return 0;\n}\n'
    pre="$sig_ok$legacy$head$sdg$adopt$qstart$bcast"          # everything up to the cooldown tracker
    mid="$ct$wal$maint$rpc$loop"                                # the rest of startup + main loop
    good="$pre$mid$sd_pre$q$sd_post$tail"

    # Build a fixture: printf "$..." > file (\n in the pieces are expanded).
    mk() { printf "$2" > "$tmp/$1.cpp"; }

    # POSITIVE: the real shape.
    mk g1 "$good"
    # POSITIVE: an early return AFTER a guard, and reads of guarded pointers --
    # the rules must not reject what a real main does.
    mk g2 "$pre$ct        if (!g_node_context.cooldown_tracker) return 1;\n$wal$maint$rpc        if (x) { return 1; }\n$loop$sd_pre$q$sd_post$tail"
    # POSITIVE g3 (rule 8): the early exit stops the producers first.
    mk g3 "$pre$ct        if (bad) {\n            g_node_context.StopProducers();\n            ReleaseNodeIndexes();\n            delete Dilithion::g_chainParams;\n            return 3;\n        }\n$wal$maint$rpc$loop$sd_pre$q$sd_post$tail"
    # POSITIVE g4 (rule 7): the one-line handler shape, flag stores only.
    mk g4 "void SignalHandler(int s) { g_node_state.running = false; }\n$legacy$head$sdg$adopt$qstart$bcast$mid$sd_pre$q$sd_post$tail"

    # NEGATIVE b1 (E1/E2 shape): the old first stage -- bare nulls before the quiesce.
    mk b1 "$pre$mid$arm        g_node_context.cooldown_tracker = nullptr;\n        g_node_context.sync_coordinator.reset();\n        p2p_maint_thread.join();\n        rpc_server.Stop();\n        cached_stats.Stop();\n        g_node_context.connman->StopThreads();\n        integrity_monitor->Stop();\n$q$sd_post$tail"
    # NEGATIVE b2: no quiesce at all in the shutdown section.
    mk b2 "$pre$mid$sd_pre$sd_post$tail"
    # NEGATIVE b3 (E3 shape): the fee estimator freed BEFORE the quiesce.
    mk b3 "$pre$mid$sd_pre        fee_estimator_owner.reset();\n$q$sd_post$tail"
    # NEGATIVE b4: ShutdownSignatureVerifier() before the quiesce (the queue still verifies).
    mk b4 "$pre$mid$sd_pre        ShutdownSignatureVerifier();\n$q$sd_post$tail"
    # NEGATIVE b5: the maintenance thread joined AFTER the quiesce (old order: after Shutdown()).
    mk b5 "$pre$mid$arm        rpc_server.Stop();\n        http_server.Stop();\n        cached_stats.Stop();\n        g_node_context.connman->StopThreads();\n        integrity_monitor->Stop();\n$q$sd_post        p2p_maint_thread.join();\n$tail"
    # NEGATIVE b6 (E4 shape): wallet with no guard after it.
    mk b6 "$pre$ct        CWallet wallet;\n        g_node_state.wallet = &wallet;\n$maint$rpc$loop$sd_pre$q$sd_post$tail"
    # NEGATIVE b7: the guard after wallet detaches the WRONG field.
    mk b7 "$pre$ct        CWallet wallet;\n        g_node_state.wallet = &wallet;\n        NodeQuiesceGuard quiesce_wallet{NodeContext::DETACH_RPC_SERVER};\n$maint$rpc$loop$sd_pre$q$sd_post$tail"
    # NEGATIVE b8: an early return between wallet and its guard.
    mk b8 "$pre$ct        CWallet wallet;\n        g_node_state.wallet = &wallet;\n        if (!wallet.Load()) return 1;\n        NodeQuiesceGuard quiesce_wallet{NodeContext::DETACH_WALLET};\n$maint$rpc$loop$sd_pre$q$sd_post$tail"
    # NEGATIVE b9: the wallet guard nested in a block (destroyed at once).
    mk b9 "$pre$ct        CWallet wallet;\n        g_node_state.wallet = &wallet;\n        { NodeQuiesceGuard quiesce_wallet{NodeContext::DETACH_WALLET}; }\n$maint$rpc$loop$sd_pre$q$sd_post$tail"
    # NEGATIVE b10: a static guard (destroyed after main returns).
    mk b10 "$pre$ct        CWallet wallet;\n        g_node_state.wallet = &wallet;\n        static NodeQuiesceGuard quiesce_wallet{NodeContext::DETACH_WALLET};\n$maint$rpc$loop$sd_pre$q$sd_post$tail"
    # NEGATIVE b11: rpc_server not published into g_node_context (StopProducers cannot reach it).
    mk b11 "$pre$ct$wal$maint        CRPCServer rpc_server(8332);\n        g_node_state.rpc_server = &rpc_server;\n        NodeQuiesceGuard quiesce_rpc_server{NodeContext::DETACH_RPC_SERVER};\n$loop$sd_pre$q$sd_post$tail"
    # NEGATIVE b12 (E5 shape): SignalHandler calls Stop() through g_node_state.
    mk b12 "void SignalHandler(int signal) {\n    g_node_state.running = false;\n    if (g_node_state.rpc_server) {\n        g_node_state.rpc_server->Stop();\n    }\n}\n$legacy$head$sdg$adopt$qstart$bcast$mid$sd_pre$q$sd_post$tail"
    # NEGATIVE b13: a NEW publication of an unlisted local into a guarded field.
    mk b13 "$pre$ct$wal$maint$rpc        CVDFMiner vdf_miner;\n        g_node_context.vdf_miner = &vdf_miner;\n$loop$sd_pre$q$sd_post$tail"
    # NEGATIVE b14: the quiesce present only in a comment.
    mk b14 "$pre$mid$sd_pre        // g_node_context.QuiesceAndDetach(NodeContext::DETACH_ALL);\n$sd_post$tail"
    # NEGATIVE b15: the quiesce inside a conditional block (a dip before the frees).
    mk b15 "$pre$mid$sd_pre        if (x) {\n    $q        }\n$sd_post$tail"
    # NEGATIVE b16: g_fee_estimator nulled by hand (E3 bare write).
    mk b16 "$pre$mid$sd_pre$q        g_fee_estimator = nullptr;\n$sd_post$tail"
    # NEGATIVE b17: a free the check must see is MISSING (fail closed, not skip).
    mk b17 "$pre$mid$sd_pre$q        g_node_context.connman->StopNodes();\n        g_node_context.Shutdown();\n$tail"
    # NEGATIVE b18: another listed local declared before the previous one's guard.
    mk b18 "$pre        CCooldownTracker cooldown_tracker(5);\n        CWallet wallet;\n        NodeQuiesceGuard quiesce_cooldown_tracker{NodeContext::DETACH_COOLDOWN_TRACKER};\n        NodeQuiesceGuard quiesce_wallet{NodeContext::DETACH_WALLET};\n$maint$rpc$loop$sd_pre$q$sd_post$tail"
    # NEGATIVE b19: sync_coordinator moved out by hand.
    mk b19 "$pre$mid$sd_pre$q        auto s = std::move(g_node_context.sync_coordinator);\n$sd_post$tail"
    # NEGATIVE b20 (rule 8): an early exit deletes g_chainParams after the
    # producers started, releasing only the indexes first (dilv's shape before).
    mk b20 "$pre$ct        if (bad) {\n            ReleaseNodeIndexes();\n            delete Dilithion::g_chainParams;\n            return 3;\n        }\n$wal$maint$rpc$loop$sd_pre$q$sd_post$tail"
    # NEGATIVE b21 (rule 8): the same exit with a CONDITIONAL StopProducers() on one line.
    mk b21 "$pre$ct        if (bad) {\n            if (x) g_node_context.StopProducers();\n            delete Dilithion::g_chainParams;\n            return 3;\n        }\n$wal$maint$rpc$loop$sd_pre$q$sd_post$tail"

    # ---- lane E fold, round 1 --------------------------------------------
    # NEGATIVE b22 (rule 7, E3): the pre-fold handler -- LogPrintf before the flag.
    mk b22 "void SignalHandler(int signal) {\n    LogPrintf(ALL, INFO, \"sig %%d\", signal);\n    g_node_state.running = false;\n}\n$legacy$head$sdg$adopt$qstart$bcast$mid$sd_pre$q$sd_post$tail"
    # NEGATIVE b23 (rule 7): std::cout in the handler.
    mk b23 "void SignalHandler(int signal) {\n    g_node_state.running = false;\n    std::cout << \"bye\" << std::endl;\n}\n$legacy$head$sdg$adopt$qstart$bcast$mid$sd_pre$q$sd_post$tail"
    # NEGATIVE b24 (rule 7): a one-line handler with a call before the flag.
    mk b24 "void SignalHandler(int s) { LogPrintf(ALL, INFO, \"s\"); g_node_state.running = false; }\n$legacy$head$sdg$adopt$qstart$bcast$mid$sd_pre$q$sd_post$tail"
    # NEGATIVE b25 (rule 7): the flag store is conditional.
    mk b25 "void SignalHandler(int signal) {\n    if (signal == 2)\n        g_node_state.running = false;\n}\n$legacy$head$sdg$adopt$qstart$bcast$mid$sd_pre$q$sd_post$tail"
    # NEGATIVE b26 (rule 7): the handler never requests shutdown.
    mk b26 "void SignalHandler(int signal) {\n    g_shutdown_signal = signal;\n}\n$legacy$head$sdg$adopt$qstart$bcast$mid$sd_pre$q$sd_post$tail"
    # NEGATIVE b27 (rule 7): an atomic store CALL (.store is a call; only plain stores pass).
    mk b27 "void SignalHandler(int signal) {\n    g_node_state.running.store(false);\n}\n$legacy$head$sdg$adopt$qstart$bcast$mid$sd_pre$q$sd_post$tail"
    # NEGATIVE b28 (rule 1, S14): an unbraced if (false) directly above the quiesce.
    mk b28 "$pre$mid$sd_pre        if (false)\n$q$sd_post$tail"
    # NEGATIVE b29 (rule 1): a MULTI-LINE unbraced condition above the quiesce.
    mk b29 "$pre$mid$sd_pre        if (skip_quiesce &&\n            !force)\n$q$sd_post$tail"
    # NEGATIVE b30 (rule 1): an unbraced else above the quiesce.
    mk b30 "$pre$mid$sd_pre        if (x) Tick();\n        else\n$q$sd_post$tail"
    # NEGATIVE b31 (rule 8): an unbraced if on the line ABOVE the early exit's StopProducers().
    mk b31 "$pre$ct        if (bad) {\n            if (x)\n                g_node_context.StopProducers();\n            delete Dilithion::g_chainParams;\n            return 3;\n        }\n$wal$maint$rpc$loop$sd_pre$q$sd_post$tail"
    # NEGATIVE b32 (rule 5): an unbraced if above a NodeQuiesceGuard.
    mk b32 "$pre        CCooldownTracker cooldown_tracker(5);\n        g_node_context.cooldown_tracker = &cooldown_tracker;\n        if (x)\n        NodeQuiesceGuard quiesce_cooldown_tracker{NodeContext::DETACH_COOLDOWN_TRACKER};\n$wal$maint$rpc$loop$sd_pre$q$sd_post$tail"
    # NEGATIVE b33 (rule 2b, S11): a g_node_context member freed before the quiesce.
    mk b33 "$pre$mid$sd_pre        g_node_context.peer_manager.reset();\n$q$sd_post$tail"
    # NEGATIVE b34 (rule 4, S12): the wallet pointer nulled by hand.
    mk b34 "$pre$mid$sd_pre$q        g_node_context.wallet = nullptr;\n$sd_post$tail"
    # NEGATIVE b35 (rule 4, S13): the message processor nulled by hand.
    mk b35 "$pre$mid        g_node_context.message_processor = nullptr;\n        g_message_processor.store(nullptr);\n$sd_pre$q$sd_post$tail"
    # NEGATIVE b36 (rule 3b, E2): CConnman stopped BEFORE the RPC server.
    mk b36 "$pre$mid$arm        p2p_maint_thread.join();\n        g_node_context.connman->StopThreads();\n        rpc_server.Stop();\n        http_server.Stop();\n        cached_stats.Stop();\n        integrity_monitor->Stop();\n$q$sd_post$tail"
    # NEGATIVE b37 (rule 9b, E2): the pre-fold CConnman::Stop() -- the CNode free -- before the quiesce.
    mk b37 "$pre$mid$arm        p2p_maint_thread.join();\n        rpc_server.Stop();\n        http_server.Stop();\n        g_node_context.connman->Stop();\n        g_node_context.connman->StopThreads();\n        cached_stats.Stop();\n        integrity_monitor->Stop();\n$q$sd_post$tail"
    # NEGATIVE b38 (rule 2, E2): the CNode free before the quiesce (broadcaster still live).
    mk b38 "$pre$mid$sd_pre        g_node_context.connman->StopNodes();\n$q        ShutdownSignatureVerifier();\n        g_node_context.Shutdown();\n        if (fee_estimator_owner) {\n            fee_estimator_owner.reset();\n        }\n        delete g_tx_relay_manager.load();\n        DFMP::ShutdownDFMP(d, h);\n        ReleaseNodeIndexes();\n        utxo_set.Close();\n        blockchain.Close();\n        delete Dilithion::g_chainParams;\n$tail"
    # NEGATIVE b39 (rule 9b, E2): an early exit frees the CNodes while the holders run.
    mk b39 "$pre$ct$wal$maint$rpc        if (bad) {\n            g_node_context.connman->Stop();\n            return 1;\n        }\n$loop$sd_pre$q$sd_post$tail"
    # NEGATIVE b40 (rule 9, E2): the async broadcaster declared BEFORE the shutdown guard.
    mk b40 "$sig_ok$legacy$head$qstart$bcast$sdg$adopt$mid$sd_pre$q$sd_post$tail"
    # NEGATIVE b41 (rule 10, E1/E5/E6): no policy adoption.
    mk b41 "$sig_ok$legacy$head$sdg$qstart$bcast$mid$sd_pre$q$sd_post$tail"
    # NEGATIVE b42 (rule 10): the policy adopted only AFTER the first guard.
    mk b42 "$sig_ok$legacy$head$sdg$qstart$bcast$adopt$mid$sd_pre$q$sd_post$tail"
    # NEGATIVE b43 (rule 10, E6): the legacy detach misses the wallet copy.
    mk b43 "$sig_ok""static void DetachLegacyNodeState(unsigned fields) noexcept {\n    if (fields & NodeContext::DETACH_RPC_SERVER) g_node_state.rpc_server = nullptr;\n    if (fields & NodeContext::DETACH_ASYNC_BROADCASTER) g_async_broadcaster = nullptr;\n}\n$head$sdg$adopt$qstart$bcast$mid$sd_pre$q$sd_post$tail"
    # NEGATIVE b44 (rule 10): the legacy detach nulls wallet under the WRONG token.
    mk b44 "$sig_ok""static void DetachLegacyNodeState(unsigned fields) noexcept {\n    if (fields & NodeContext::DETACH_RPC_SERVER) g_node_state.rpc_server = nullptr;\n    if (fields & NodeContext::DETACH_RPC_SERVER) g_node_state.wallet = nullptr;\n    if (fields & NodeContext::DETACH_ASYNC_BROADCASTER) g_async_broadcaster = nullptr;\n}\n$head$sdg$adopt$qstart$bcast$mid$sd_pre$q$sd_post$tail"
    # NEGATIVE b45 (rule 10): the policy call is the body of an unbraced if.
    mk b45 "$sig_ok$legacy$head$sdg        if (config.shutdown_timeout > 0)\n$adopt$qstart$bcast$mid$sd_pre$q$sd_post$tail"
    # NEGATIVE b46 (rule 4b): g_message_processor nulled BEFORE the quiesce.
    mk b46 "$pre$mid$sd_pre        g_message_processor.store(nullptr);\n$q$sd_post$tail"
    # NEGATIVE b47 (rule 4b): the legacy broadcaster copy nulled by hand before the quiesce.
    mk b47 "$pre$mid$sd_pre        g_async_broadcaster = nullptr;\n$q$sd_post$tail"
    # NEGATIVE b48 (rule 4b): a legacy g_node_state copy nulled in startup code.
    mk b48 "$pre$ct$wal        g_node_state.wallet = nullptr;\n$maint$rpc$loop$sd_pre$q$sd_post$tail"
    # NEGATIVE b49 (rule 3b): the HTTP server stopped AFTER CConnman's threads.
    mk b49 "$pre$mid$arm        p2p_maint_thread.join();\n        rpc_server.Stop();\n        g_node_context.connman->StopThreads();\n        http_server.Stop();\n        cached_stats.Stop();\n        integrity_monitor->Stop();\n$q$sd_post$tail"
    # NEGATIVE b50 (rule 9b): the CNode free spelled through .get() in an early exit.
    mk b50 "$pre$ct$wal$maint$rpc        if (bad) {\n            g_node_context.connman.get()->Stop();\n            return 1;\n        }\n$loop$sd_pre$q$sd_post$tail"
    # NEGATIVE b51 (rule 7): a forward declaration first, then a handler that logs.
    mk b51 "void SignalHandler(int signal);\nvoid SignalHandler(int signal) {\n    LogPrintf(ALL, INFO, \"s\");\n    g_node_state.running = false;\n}\n$legacy$head$sdg$adopt$qstart$bcast$mid$sd_pre$q$sd_post$tail"
    # NEGATIVE b52 (rule 4b): a ONE-LINE DetachLegacyNodeState must not exempt the next function.
    mk b52 "$sig_ok""CAsyncBroadcaster* g_async_broadcaster = nullptr;\nstatic void DetachLegacyNodeState(unsigned fields) noexcept { if (fields & NodeContext::DETACH_RPC_SERVER) g_node_state.rpc_server = nullptr; if (fields & NodeContext::DETACH_WALLET) g_node_state.wallet = nullptr; if (fields & NodeContext::DETACH_ASYNC_BROADCASTER) g_async_broadcaster = nullptr; }\nstatic void Other() {\n    g_node_state.wallet = nullptr;\n}\n$head$sdg$adopt$qstart$bcast$mid$sd_pre$q$sd_post$tail"
    # POSITIVE g5 (rule 7): a forward declaration first, then the flag-only handler.
    mk g5 "void SignalHandler(int signal);\n$good"

    # ---- lane E fold, round 2 --------------------------------------------
    # NEGATIVE b53 (rule 8, finding (a)): a StopProducers() in an EARLIER,
    # CLOSED branch does not dominate a later exit's delete. Accepted if the
    # dip test (md[k] < rd) is broken -- e.g. compared against an unset depth.
    mk b53 "$pre$ct        if (a) {\n            g_node_context.StopProducers();\n            ReleaseNodeIndexes();\n        }\n        if (bad) {\n            delete Dilithion::g_chainParams;\n            return 3;\n        }\n$wal$maint$rpc$loop$sd_pre$q$sd_post$tail"
    # NEGATIVE b54 (rule 3b, finding (b)): a braced if (false) decoy in the
    # right order, while the REAL statements run CConnman before RPC/HTTP.
    mk b54 "$pre$mid$arm$j_ok        if (false) {\n            rpc_server.Stop();\n            http_server.Stop();\n            g_node_context.connman->StopThreads();\n        }\n$st_ok        rpc_server.Stop();\n        http_server.Stop();\n        cached_stats.Stop();\n$im_ok$q$sd_post$tail"
    # NEGATIVE b55 (rule 3a, finding (b)): the RPC/HTTP stops exist only inside a lambda.
    mk b55 "$pre$mid$arm$j_ok        auto decoy = [&] {\n            rpc_server.Stop();\n            http_server.Stop();\n        };\n        cached_stats.Stop();\n$st_ok$im_ok$q$sd_post$tail"
    # NEGATIVE b56 (rule 3a, finding (b)): the only RPC stop is inside a braced if (false).
    mk b56 "$pre$mid$arm$j_ok        if (false) {\n            rpc_server.Stop();\n        }\n        http_server.Stop();\n        cached_stats.Stop();\n$st_ok$im_ok$q$sd_post$tail"
    # NEGATIVE b57 (rule 3a): the only HTTP stop is the body of an unbraced if (false).
    mk b57 "$pre$mid$arm$j_ok        rpc_server.Stop();\n        if (false) http_server.Stop();\n        cached_stats.Stop();\n$st_ok$im_ok$q$sd_post$tail"
    # NEGATIVE b58 (rule 3a): the join is guarded by if (false) {, not joinable().
    mk b58 "$pre$mid$arm        if (false) {\n            p2p_maint_thread.join();\n        }\n        rpc_server.Stop();\n        http_server.Stop();\n        cached_stats.Stop();\n$st_ok$im_ok$q$sd_post$tail"
    # POSITIVE g6 (rule 3b, finding (b)): an early-exit branch in the section
    # stops RPC/HTTP before the normal-path join -- not a pinned statement, so
    # it neither satisfies nor breaks the order (it used to FALSE-FAIL).
    mk g6 "$pre$mid$arm        if (fast_exit) {\n            rpc_server.Stop();\n            http_server.Stop();\n        }\n$sd_body$q$sd_post$tail"
    # NEGATIVE b59 (rule 10, finding (c)): a token-guarded null behind if (false).
    mk b59 "$sig_ok""CAsyncBroadcaster* g_async_broadcaster = nullptr;\nstatic void DetachLegacyNodeState(unsigned fields) noexcept {\n    if (fields & NodeContext::DETACH_RPC_SERVER) g_node_state.rpc_server = nullptr;\n    if (false) if (fields & NodeContext::DETACH_WALLET) g_node_state.wallet = nullptr;\n    if (fields & NodeContext::DETACH_ASYNC_BROADCASTER) g_async_broadcaster = nullptr;\n}\n$head$sdg$adopt$qstart$bcast$mid$sd_pre$q$sd_post$tail"
    # NEGATIVE b60 (rule 10): an extra statement in the legacy detach.
    mk b60 "$sig_ok""CAsyncBroadcaster* g_async_broadcaster = nullptr;\nstatic void DetachLegacyNodeState(unsigned fields) noexcept {\n    if (fields & NodeContext::DETACH_RPC_SERVER) g_node_state.rpc_server = nullptr;\n    if (fields & NodeContext::DETACH_WALLET) g_node_state.wallet = nullptr;\n    if (fields & NodeContext::DETACH_ASYNC_BROADCASTER) g_async_broadcaster = nullptr;\n    g_node_state.wallet = &other_wallet;\n}\n$head$sdg$adopt$qstart$bcast$mid$sd_pre$q$sd_post$tail"
    # POSITIVE g7 (rule 10, finding (c)): braced clauses, one-line and multi-line.
    mk g7 "$sig_ok""CAsyncBroadcaster* g_async_broadcaster = nullptr;\nstatic void DetachLegacyNodeState(unsigned fields) noexcept {\n    if (fields & NodeContext::DETACH_RPC_SERVER) { g_node_state.rpc_server = nullptr; }\n    if (fields & NodeContext::DETACH_WALLET) {\n        g_node_state.wallet = nullptr;\n    }\n    if (fields & NodeContext::DETACH_ASYNC_BROADCASTER) g_async_broadcaster = nullptr;\n}\n$head$sdg$adopt$qstart$bcast$mid$sd_pre$q$sd_post$tail"
    # NEGATIVE b61 (rule D, finding (d)): an #ifdef twin of SignalHandler that logs.
    mk b61 "#ifdef NEVER\n$sig_ok#else\nvoid SignalHandler(int signal) {\n    LogPrintf(ALL, INFO, \"s\");\n    g_node_state.running = false;\n}\n#endif\n$legacy$head$sdg$adopt$qstart$bcast$mid$sd_pre$q$sd_post$tail"
    # NEGATIVE b62 (rule D): an #ifdef twin of DetachLegacyNodeState that skips wallet.
    mk b62 "$sig_ok#ifdef NEVER\n$legacy#else\nstatic void DetachLegacyNodeState(unsigned fields) noexcept {\n    if (fields & NodeContext::DETACH_RPC_SERVER) g_node_state.rpc_server = nullptr;\n}\n#endif\n$head$sdg$adopt$qstart$bcast$mid$sd_pre$q$sd_post$tail"
    # NEGATIVE b63 (rule D): a second NodeContextShutdownGuard object, declared after the holders.
    mk b63 "$pre$mid$sdg$sd_pre$q$sd_post$tail"
    # NEGATIVE b64 (rule D): a second CRPCServer rpc_server( declaration.
    mk b64 "$pre$ct$wal$maint#ifdef NEVER\n        CRPCServer rpc_server(1);\n#endif\n$rpc$loop$sd_pre$q$sd_post$tail"
    # NEGATIVE b65 (rule 9b, finding (e)): g_node_context.Shutdown() -- a CNode
    # free -- after startup, before the shutdown section.
    mk b65 "$pre$ct$wal$maint$rpc        g_node_context.Shutdown();\n$loop$sd_pre$q$sd_post$tail"
    # NEGATIVE b66 (rule 9b): g_node_context.Reset() in startup code.
    mk b66 "$pre$ct$wal$maint$rpc        if (bad) {\n            g_node_context.Reset();\n        }\n$loop$sd_pre$q$sd_post$tail"
    # NEGATIVE b67 (rule 9b): the connman owner moved out (and so destroyed) early.
    mk b67 "$pre$ct$wal$maint$rpc        auto c = std::move(g_node_context.connman);\n$loop$sd_pre$q$sd_post$tail"
    # NEGATIVE b68 (rule 1, preprocessor): the quiesce inside #if 0.
    mk b68 "$pre$mid$sd_pre#if 0\n$q#endif\n$sd_post$tail"
    # NEGATIVE b69 (rule 3a, preprocessor): the RPC stop inside #if 0.
    mk b69 "$pre$mid$arm$j_ok#if 0\n        rpc_server.Stop();\n#endif\n        http_server.Stop();\n        cached_stats.Stop();\n$st_ok$im_ok$q$sd_post$tail"
    # NEGATIVE b70 (rule 5, preprocessor): a guard inside #ifdef.
    mk b70 "$pre        CCooldownTracker cooldown_tracker(5);\n        g_node_context.cooldown_tracker = &cooldown_tracker;\n#ifdef NEVER\n        NodeQuiesceGuard quiesce_cooldown_tracker{NodeContext::DETACH_COOLDOWN_TRACKER};\n#endif\n$wal$maint$rpc$loop$sd_pre$q$sd_post$tail"
    # NEGATIVE b71 (rule 8, preprocessor): the early exit's StopProducers() inside #if 0.
    mk b71 "$pre$ct        if (bad) {\n#if 0\n            g_node_context.StopProducers();\n#endif\n            delete Dilithion::g_chainParams;\n            return 3;\n        }\n$wal$maint$rpc$loop$sd_pre$q$sd_post$tail"
    # NEGATIVE b72 (rule 8): StopProducers() in one case, the delete in ANOTHER
    # case of the same switch -- same depth, no dip between, yet it does not
    # dominate. The scan's case-label stop is what rejects it (the Tick(); keeps
    # the unbraced-above test out of it: measured by deleting the case stop).
    mk b72 "$pre$ct        switch (why) {\n        case 1:\n            Tick();\n            g_node_context.StopProducers();\n            break;\n        case 2:\n            delete Dilithion::g_chainParams;\n            return 3;\n        }\n$wal$maint$rpc$loop$sd_pre$q$sd_post$tail"

    # --- Round 3 (fresh-context review of round 2): honest shapes that the
    # round-2 rules claimed to catch and did not.
    # NEGATIVE b73 (rule 4b): a ONE-LINE helper nulls a legacy copy. It starts
    # at depth 0 but is a function body, not the file-scope definition.
    mk b73 "$sig_ok$legacy""void ClearWallet() { g_node_state.wallet = nullptr; }\n$head$sdg$adopt$qstart$bcast$mid$sd_pre$q$sd_post$tail"
    # NEGATIVE b74 (rule 4b): the same for g_message_processor.store(nullptr).
    mk b74 "$sig_ok$legacy""static void DropMp() { g_message_processor.store(nullptr); }\n$head$sdg$adopt$qstart$bcast$mid$sd_pre$q$sd_post$tail"
    # NEGATIVE b75 (rule 2b): `delete(x)` -- no space -- before the quiesce.
    mk b75 "$pre$mid$sd_pre        delete(g_owner);\n$q$sd_post$tail"
    # NEGATIVE b76 (rule 8): an early exit deletes g_chainParams as
    # `delete(...)` with no StopProducers() first.
    mk b76 "$pre$ct        if (bad) {\n            ReleaseNodeIndexes();\n            delete(Dilithion::g_chainParams);\n            return 3;\n        }\n$wal$maint$rpc$loop$sd_pre$q$sd_post$tail"
    # NEGATIVE b77 (rule 4): sync_coordinator nulled by a write WRAPPED after
    # its `=` (the old check accepted any value on the next line).
    mk b77 "$pre$mid$sd_pre        g_node_context.sync_coordinator =\n            nullptr;\n$q$sd_post$tail"
    # NEGATIVE b78 (rule 4): the same wrap on cooldown_tracker.
    mk b78 "$pre$mid$sd_pre        g_node_context.cooldown_tracker =\n            nullptr;\n$q$sd_post$tail"
    # NEGATIVE b79 (rule D): an #ifdef twin of SignalHandler with its return
    # type on the line above the name, doing I/O. Rule 7 reads the first
    # (flag-only) definition, so only rule D can see the twin.
    mk b79 "$sig_ok#ifdef NEVER\nvoid\nSignalHandler(int signal) {\n    LogPrintf(ALL, INFO, \"s\");\n    g_node_state.running = false;\n}\n#endif\n$legacy$head$sdg$adopt$qstart$bcast$mid$sd_pre$q$sd_post$tail"
    # POSITIVE g8 (rule 4): the real mains' wrapped `sync_coordinator =` /
    # `std::make_unique<...>(...)` assignment is accepted.
    mk g8 "$pre$ct        g_node_context.sync_coordinator =\n            std::make_unique<Adapter>(x);\n$wal$maint$rpc$loop$sd_pre$q$sd_post$tail"

    # --- round 4: the fresh-context review of round 3 ---
    # NEGATIVE b80 (rule D): an #ifdef twin of SignalHandler that logs, inside
    # an `extern "C" { }` block. Round 3 counted only depth-0 lines, so a twin
    # in any braced block was not counted.
    mk b80 "#ifdef NEVER\n$sig_ok#else\nextern \"C\" {\nvoid SignalHandler(int signal) { LogPrintf(ALL, INFO, \"s\"); g_node_state.running = false; }\n}\n#endif\n$legacy$head$sdg$adopt$qstart$bcast$mid$sd_pre$q$sd_post$tail"
    # NEGATIVE b81 (rule D): the same twin inside `namespace {`.
    mk b81 "#ifdef NEVER\n$sig_ok#else\nnamespace {\nvoid SignalHandler(int signal) { LogPrintf(ALL, INFO, \"s\"); g_node_state.running = false; }\n}\n#endif\n$legacy$head$sdg$adopt$qstart$bcast$mid$sd_pre$q$sd_post$tail"
    # NEGATIVE b82 (rule D): a twin whose parameter list starts on the next line.
    mk b82 "$sig_ok#ifdef NEVER\nvoid SignalHandler\n(int signal) {\n    LogPrintf(ALL, INFO, \"s\");\n    g_node_state.running = false;\n}\n#endif\n$legacy$head$sdg$adopt$qstart$bcast$mid$sd_pre$q$sd_post$tail"
    # NEGATIVE b83 (rule 4b): g_message_processor nulled with an explicit
    # memory order, before the quiesce (the mains spell .store(x, order) often).
    mk b83 "$pre$mid$sd_pre        g_message_processor.store(nullptr, std::memory_order_release);\n$q$sd_post$tail"
    # NEGATIVE b84 (rule 4b): the same store wrapped after its `(`.
    mk b84 "$pre$mid$sd_pre        g_message_processor.store(\n            nullptr);\n$q$sd_post$tail"
    # NEGATIVE b85 (rule 8): an early exit deletes `::Dilithion::g_chainParams`.
    mk b85 "$pre$ct        if (bad) {\n            ReleaseNodeIndexes();\n            delete ::Dilithion::g_chainParams;\n            return 3;\n        }\n$wal$maint$rpc$loop$sd_pre$q$sd_post$tail"
    # NEGATIVE b86 (rule 8): an early exit's `delete(` wrapped onto the next line.
    mk b86 "$pre$ct        if (bad) {\n            ReleaseNodeIndexes();\n            delete(\n                Dilithion::g_chainParams);\n            return 3;\n        }\n$wal$maint$rpc$loop$sd_pre$q$sd_post$tail"
    # NEGATIVE b87 (rule 2b): `delete` / `g_owner;` wrapped, before the quiesce.
    mk b87 "$pre$mid$sd_pre        delete\n            g_owner;\n$q$sd_post$tail"
    # POSITIVE g9 (rule D): the ONLY SignalHandler definition inside
    # `extern "C" { }`, a forward declaration split over two lines, and CALLS
    # that round 3 counted as definitions -- a wrapper function, a macro, and a
    # wrapper of DetachLegacyNodeState.
    mk g9 "void SignalHandler(\n    int signal);\nextern \"C\" {\n$sig_ok}\nstatic void OnTerm(int s) { SignalHandler(s); }\n#define RAISE_SHUTDOWN() SignalHandler(SIGINT)\n$legacy""static void DetachAll() { DetachLegacyNodeState(~0u); }\n$head$sdg$adopt$qstart$bcast$mid$sd_pre$q$sd_post$tail"
    # POSITIVE g10 (rules 4 and 4b): `sync_coordinator =` wrapped onto an
    # #ifdef whose branches both make_unique (one spelled ::std::), and a
    # memory-ordered store(nullptr) dominated by the quiesce.
    mk g10 "$pre$ct        g_node_context.sync_coordinator =\n#ifdef FOO\n            std::make_unique<A>(x);\n#else\n            ::std::make_unique<B>(x);\n#endif\n        g_node_context.sync_coordinator = ::std::make_unique<C>(y);\n$wal$maint$rpc$loop$sd_pre$q        g_message_processor.store(nullptr, std::memory_order_release);\n$sd_post$tail"

    # --- round 5: the fresh-context review of round 4 ---
    # NEGATIVE b88 (rule D): an #ifdef _WIN32 twin with a calling-convention
    # token between `void` and the name, doing I/O. Round 4 required `void`
    # directly before the name and did not count it; rule 7 reads the first
    # (flag-only) definition. The mains already define `static LONG WINAPI
    # CrashHandler(` under #ifdef _WIN32, so this spelling is an honest one.
    mk b88 "$sig_ok#ifdef _WIN32\nvoid __cdecl SignalHandler(int signal) { LogPrintf(ALL, INFO, \"s\"); g_node_state.running = false; }\n#endif\n$legacy$head$sdg$adopt$qstart$bcast$mid$sd_pre$q$sd_post$tail"
    # NEGATIVE b89 (rule D): the twin's return type and a GNU attribute on the
    # line above the name.
    mk b89 "$sig_ok#ifdef NEVER\nstatic void __attribute__((unused))\nSignalHandler(int signal) {\n    LogPrintf(ALL, INFO, \"s\");\n    g_node_state.running = false;\n}\n#endif\n$legacy$head$sdg$adopt$qstart$bcast$mid$sd_pre$q$sd_post$tail"
    # NEGATIVE b90 (rule D): a trailing-return-type twin.
    mk b90 "$sig_ok#ifdef NEVER\nauto SignalHandler(int signal) -> void {\n    LogPrintf(ALL, INFO, \"s\");\n    g_node_state.running = false;\n}\n#endif\n$legacy$head$sdg$adopt$qstart$bcast$mid$sd_pre$q$sd_post$tail"
    # NEGATIVE b91 (rule D): a twin whose name is written ::SignalHandler.
    mk b91 "$sig_ok#ifdef NEVER\nvoid ::SignalHandler(int signal) {\n    LogPrintf(ALL, INFO, \"s\");\n    g_node_state.running = false;\n}\n#endif\n$legacy$head$sdg$adopt$qstart$bcast$mid$sd_pre$q$sd_post$tail"
    # NEGATIVE b92 (rule D): an EMPTY DetachLegacyNodeState twin with a
    # calling-convention token (it nulls nothing, so only rule D sees it).
    mk b92 "$sig_ok$legacy#ifdef NEVER\nstatic void __cdecl DetachLegacyNodeState(unsigned fields) noexcept {}\n#endif\n$head$sdg$adopt$qstart$bcast$mid$sd_pre$q$sd_post$tail"
    # NEGATIVE b93 (rule 7): a forward declaration split after its parameter
    # list, a flag-only helper, then the real handler, which logs. Round 4's
    # rule 7 started at the declaration line (it does not end in `;`) and
    # walked into the HELPER's body; it now uses rule D's definition test.
    mk b93 "void SignalHandler(int signal)\n    noexcept;\nstatic void Helper(int signal) {\n    g_shutdown_signal = signal;\n    g_node_state.running = false;\n}\nvoid SignalHandler(int signal) noexcept {\n    LogPrintf(ALL, INFO, \"s\");\n    g_node_state.running = false;\n}\n$legacy$head$sdg$adopt$qstart$bcast$mid$sd_pre$q$sd_post$tail"
    # POSITIVE g11 (rules D and 7): that split declaration directly above the
    # flag-only handler; a `static LONG WINAPI` function (the mains' crash
    # handler shape); a `void __cdecl` wrapper that CALLS the handler; and a
    # `(void)` cast of a call -- none is a second definition.
    mk g11 "void SignalHandler(int signal)\n    noexcept;\n$sig_ok#ifdef _WIN32\nstatic LONG WINAPI CrashHandler(void* info) { return 0; }\nvoid __cdecl OnExit(int s) { SignalHandler(s); }\n#endif\nstatic void Raise() { (void)SignalHandler(2); }\n$legacy$head$sdg$adopt$qstart$bcast$mid$sd_pre$q$sd_post$tail"

    # Every negative fixture and the rule tag that must reject it. Rejection
    # for another reason -- or a crash, which prints no tag -- fails.
    expect="
b1 R4
b2 R1
b3 R2
b4 R2
b5 R3
b6 R5
b7 R5
b8 R5
b9 R5
b10 R5
b11 R6
b12 R7
b13 R6
b14 R1
b15 R1
b16 R4
b17 R2
b18 R5
b19 R4
b20 R8
b21 R8
b22 R7
b23 R7
b24 R7
b25 R7
b26 R7
b27 R7
b28 R1
b29 R1
b30 R1
b31 R8
b32 R5
b33 R2b
b34 R4
b35 R4
b36 R3b
b37 R9b
b38 R2
b39 R9b
b40 R9
b41 R10
b42 R10
b43 R10
b44 R10
b45 R10
b46 R4b
b47 R4b
b48 R4b
b49 R3b
b50 R9b
b51 R7
b52 R4b
b53 R8
b54 R3b
b55 R3a
b56 R3a
b57 R3a
b58 R3a
b59 R10
b60 R10
b61 D
b62 D
b63 D
b64 D
b65 R9b
b66 R9b
b67 R9b
b68 R1
b69 R3a
b70 R5
b71 R8
b72 R8
b73 R4b
b74 R4b
b75 R2b
b76 R8
b77 R4
b78 R4
b79 D
b80 D
b81 D
b82 D
b83 R4b
b84 R4b
b85 R8
b86 R8
b87 R2b
b88 D
b89 D
b90 D
b91 D
b92 D
b93 R7
"
    nneg=0
    while read -r fx tag; do
        [ -n "$fx" ] || continue
        nneg=$((nneg+1))
        out="$(check_file "$tmp/$fx.cpp" fixture 2>&1)"; frc=$?
        if [ "$frc" -eq 0 ]; then
            echo "  FAIL  reject $fx: a main that frees under a live producer was accepted"
            fails=$((fails+1))
        elif ! printf '%s\n' "$out" | grep -q -F "FAIL[$tag]"; then
            echo "  FAIL  reject $fx: rejected, but NOT by rule $tag -- the fixture no longer tests"
            echo "        what it names. Output:"
            printf '%s\n' "$out" | sed 's/^/          /'
            fails=$((fails+1))
        else
            echo "  PASS  reject $fx (rule $tag)"
        fi
    done <<EOF
$expect
EOF
    npos=0
    for f in g1 g2 g3 g4 g5 g6 g7 g8 g9 g10 g11; do
        npos=$((npos+1))
        if check_file "$tmp/$f.cpp" fixture >/dev/null 2>&1; then
            echo "  PASS  accept $f (a correct shape is accepted)"
        else
            echo "  FAIL  accept $f: the correct shape was rejected -- a check that rejects"
            echo "        everything proves nothing"
            check_file "$tmp/$f.cpp" fixture
            fails=$((fails+1))
        fi
    done
    echo
    if [ "$fails" -ne 0 ]; then
        echo "===== shutdown order guard SELF-TEST: FAIL ($fails) ====="; exit 1
    fi
    echo "===== shutdown order guard SELF-TEST: PASS ($nneg rejected, each by its named rule; $npos accepted) ====="
    exit 0
fi

cd "$ROOT" || exit 2
rc=0
for pair in "src/node/dilithion-node.cpp dil" "src/node/dilv-node.cpp dilv"; do
    f="${pair% *}"; prof="${pair#* }"
    out="$(check_file "$f" "$prof")"; frc=$?
    [ -n "$out" ] && printf '%s\n' "$out"
    if [ "$frc" -ne 0 ]; then rc=1; else echo "  - $f: PASS (a regression tripwire, not a proof -- see SCOPE in this script's header). Pinned definitions unique; one unconditional DETACH_ALL quiesce dominates every shutdown free; maint/stats/integrity/RPC/HTTP/net-thread stops are pinned statements before it and the CNode free a pinned statement after it; no bare write to a detached pointer; a guard after every producer-read local; producers published; SignalHandler flag stores only; every early-exit g_chainParams delete after the producers start is dominated by StopProducers(); every CNode-free entry point is in the dominated shutdown section or the unwind guard; the node-main shutdown policy adopted before the first guard, with every legacy copy detached"; fi
done
if [ "$rc" -ne 0 ]; then
    echo "===== shutdown order guard: FAIL ====="
    exit 1
fi
echo "===== shutdown order guard: PASS ====="
exit 0
