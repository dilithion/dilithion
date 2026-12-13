#!/usr/bin/env bash
# ==============================================================================
# check_d5_source_guards.sh - structural pins for the D5 route-C download clock.
# ==============================================================================
# Each rule is a count over a source file that must hold exactly. The rules are the
# P1 guard set of IMPL_R6_PLAN section 3 (Phase 1) and 5.2: a regression that would
# reintroduce a deleted shape (a re-anchoring max, the dropping reselection call, the
# old by-hash release signature), widen the clock header's dependencies, add a queue
# of orphaned requests, raise the block-worker count, start a second headers worker,
# or flip the enforcement gate by accident.
#
# Every rule is mirrored as a Boost source_guard_* case so the fast tier catches it
# before CI (the fast tier does not run ci.yml lint steps).
#
#   scripts/check_d5_source_guards.sh --self-test   rules fire on a doctored fixture tree
#   scripts/check_d5_source_guards.sh               live tree
#
# P2/P3 extend the table (gate == 1 from the flip commit, the credit-site pins).

set -u
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIVE_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

CLOCK=src/net/peer_download_clock.h
TRACKER=src/net/block_tracker.h
COORD_CPP=src/node/ibd_coordinator.cpp
COORD_H=src/node/ibd_coordinator.h
CONNMAN_H=src/net/connman.h
CONNMAN_CPP=src/net/connman.cpp
BLOCKPROC_CPP=src/node/block_processing.cpp
HEADERS_CPP=src/net/headers_manager.cpp
NET_CPP=src/net/net.cpp
FETCHER_CPP=src/net/block_fetcher.cpp
NCTX_CPP=src/core/node_context.cpp

# count_in <root> <file> <ERE>: number of matching lines (0 when the file is missing is a FAIL elsewhere).
count_in() { grep -cE -- "$3" "$1/$2" 2>/dev/null || true; }

FAILS=0
# rule <root> <label> <file> <ERE> <expected-count>
rule() {
    local root="$1" label="$2" file="$3" re="$4" want="$5"
    if [ ! -f "$root/$file" ]; then
        echo "  FAIL  $label: $file is MISSING"; FAILS=$((FAILS + 1)); return
    fi
    local got
    got="$(count_in "$root" "$file" "$re")"
    if [ "$got" = "$want" ]; then echo "  ok    $label ($got)"
    else echo "  FAIL  $label: $file has $got match(es) of /$re/, expected $want"; FAILS=$((FAILS + 1)); fi
}

# line_of <root> <file> <ERE>: first matching line number (empty: none).
line_of() { grep -nE -- "$3" "$1/$2" 2>/dev/null | head -1 | cut -d: -f1; }
# order_rule <root> <label> <file> <ERE-a> <ERE-b> <ERE-c>: a, then b, then c, each present, in that order.
order_rule() {
    local root="$1" label="$2" file="$3" a b c
    a="$(line_of "$root" "$file" "$4")"; b="$(line_of "$root" "$file" "$5")"; c="$(line_of "$root" "$file" "$6")"
    a="${a:-0}"; b="${b:-0}"; c="${c:-0}"
    if [ "$a" -gt 0 ] && [ "$b" -gt "$a" ] && [ "$c" -gt "$b" ]; then echo "  ok    $label ($a < $b < $c)"
    else echo "  FAIL  $label: $file lines $a / $b / $c are not in increasing order"; FAILS=$((FAILS + 1)); fi
}

# fn_body <root> <file> <ERE>: the lines of one function DEFINITION, found by brace matching. The first line that matches
# <ERE> starts it; the body opens at the first "{" outside the parameter list and ends at its matching "}". Comments are
# removed (a brace or a pattern in a comment neither closes the body nor counts) and string and character literals are read
# whole (a brace inside one does not count). Fold 13 (N1): an apostrophe is a digit separator ONLY inside a numeric literal (read whole
# below); any other apostrophe opens a character literal, so return'}', L'}', u'}', U'}' and u8'}' are literals, and one in a comment is
# comment text. A match that turns out to be a declaration (a ";" before any body) is skipped.
# Empty when no definition is found or the braces do not balance, so a rule over it fails closed.
fn_body() {
    awk -v re="$3" '
    BEGIN { started = 0; incom = 0; paren = 0; seen = 0; depth = 0; done = 0; buf = "" }
    done { next }
    {
        line = $0
        sub(/\r$/, "", line)
        if (!started) { if (line ~ re) { started = 1; paren = 0; seen = 0; depth = 0; buf = "" } else next }
        n = length(line); i = 1; out = ""
        while (i <= n) {
            c = substr(line, i, 1); d = substr(line, i + 1, 1)
            if (incom) { if (c == "*" && d == "/") { incom = 0; i += 2 } else i++; continue }
            if (c == "/" && d == "/") break
            if (c == "/" && d == "*") { incom = 1; i += 2; continue }
            if ((c ~ /[0-9]/ || (c == "." && d ~ /[0-9]/)) && substr(line, i - 1, 1) !~ /[0-9A-Za-z_]/) {
                out = out c; i++                      # a numeric literal (a pp-number), digit separators included
                while (i <= n) {
                    e = substr(line, i, 1); g = substr(line, i + 1, 1)
                    if (e ~ /[0-9A-Za-z_.]/) { out = out e; i++; continue }
                    if ((e == "+" || e == "-") && substr(line, i - 1, 1) ~ /[eEpP]/) { out = out e; i++; continue }
                    if (e == "\047" && g ~ /[0-9A-Za-z_]/) { out = out e; i++; continue }
                    break
                }
                continue
            }
            if (c == "\"" || c == "\047") {
                q = c; out = out c; i++
                while (i <= n) {
                    e = substr(line, i, 1); out = out e; i++
                    if (e == "\\") { out = out substr(line, i, 1); i++ }
                    else if (e == q) break
                }
                continue
            }
            out = out c
            if (!seen) {
                if (c == "(") paren++
                else if (c == ")") paren--
                else if (c == "{" && paren <= 0) { seen = 1; depth = 1 }
                else if (c == ";" && paren <= 0) { started = 0; buf = ""; out = ""; break }
            } else {
                if (c == "{") depth++
                else if (c == "}") { depth--; if (depth == 0) { done = 1; i++; break } }
            }
            i++
        }
        if (started) buf = buf out "\n"
    }
    END { if (done) printf "%s", buf }' "$1/$2" 2>/dev/null
}
# body_rule <root> <label> <file> <fn-ERE> <ERE> <expected-count>: a count over ONE function body.
body_rule() {
    local root="$1" label="$2" file="$3" fn="$4" re="$5" want="$6" body got
    if [ ! -f "$root/$file" ]; then
        echo "  FAIL  $label: $file is MISSING"; FAILS=$((FAILS + 1)); return
    fi
    body="$(fn_body "$root" "$file" "$fn")"
    if [ -z "$body" ]; then
        echo "  FAIL  $label: $file has no body for /$fn/"; FAILS=$((FAILS + 1)); return
    fi
    got="$(printf '%s\n' "$body" | grep -cE -- "$re" || true)"
    if [ "$got" = "$want" ]; then echo "  ok    $label ($got)"
    else echo "  FAIL  $label: the body of /$fn/ in $file has $got match(es) of /$re/, expected $want"; FAILS=$((FAILS + 1)); fi
}
# body_order_rule <root> <label> <file> <fn-ERE> <ERE-a> <ERE-b>: inside one function body, a appears, then b.
body_order_rule() {
    local root="$1" label="$2" file="$3" fn="$4" body a b
    if [ ! -f "$root/$file" ]; then
        echo "  FAIL  $label: $file is MISSING"; FAILS=$((FAILS + 1)); return
    fi
    body="$(fn_body "$root" "$file" "$fn")"
    a="$(printf '%s\n' "$body" | grep -nE -- "$5" | head -1 | cut -d: -f1)"
    b="$(printf '%s\n' "$body" | grep -nE -- "$6" | head -1 | cut -d: -f1)"
    a="${a:-0}"; b="${b:-0}"
    if [ "$a" -gt 0 ] && [ "$b" -gt "$a" ]; then echo "  ok    $label ($a < $b)"
    else echo "  FAIL  $label: the body of /$fn/ in $file has lines $a / $b, expected /$5/ then /$6/"; FAILS=$((FAILS + 1)); fi
}

# The clock header may include only uint256.h and the standard library.
header_includes_rule() {
    local root="$1" bad
    if [ ! -f "$root/$CLOCK" ]; then echo "  FAIL  clock header includes: $CLOCK is MISSING"; FAILS=$((FAILS + 1)); return; fi
    bad="$(grep -E '^[[:space:]]*#[[:space:]]*include[[:space:]]*"' "$root/$CLOCK" | grep -vE 'include[[:space:]]*"uint256\.h"' | tr -d '\r')"
    bad="$bad$(grep -E '^[[:space:]]*#[[:space:]]*include[[:space:]]*<(net|core|node|consensus|util|primitives|crypto|rpc|wallet)/' "$root/$CLOCK" | tr -d '\r')"
    if [ -z "$bad" ]; then echo "  ok    clock header includes nothing of the node"
    else echo "  FAIL  clock header includes node code: $bad"; FAILS=$((FAILS + 1)); fi
}

run_rules() {
    local r="$1"
    rule "$r" "no re-anchoring 'since = max' (clock)"        "$CLOCK"      'since[[:space:]]*=[[:space:]]*(std::)?max' 0
    rule "$r" "no re-anchoring 'since = max' (tracker)"      "$TRACKER"    'since[[:space:]]*=[[:space:]]*(std::)?max' 0
    rule "$r" "no dropping reselection call"                 "$COORD_CPP"  'OnPeerDisconnected\(m_blocks_sync_peer\)' 0
    rule "$r" "no old by-hash release signature"             "$TRACKER"    'OnBlockReceived\(const uint256& hash, std::vector' 0
    header_includes_rule "$r"
    rule "$r" "no FIFO of orphaned requests in the clock"    "$CLOCK"      '([Oo]rphan.*(fifo|FIFO|deque|queue)|(fifo|FIFO|deque|queue).*[Oo]rphan)' 0
    rule "$r" "NUM_BLOCK_WORKERS pinned to 1"                "$CONNMAN_H"  'NUM_BLOCK_WORKERS[[:space:]]*=[[:space:]]*1;' 1
    rule "$r" "exactly one headers worker thread start"      "$CONNMAN_CPP" 'std::thread\(&CConnman::HeadersWorkerThread' 1
    rule "$r" "enforcement gate not flipped (P1-P2: == 0)"   "$COORD_H"    'kD5EnforceCut[[:space:]]*=[[:space:]]*true' 0
    rule "$r" "enforcement gate is declared (== 1 false)"    "$COORD_H"    'kD5EnforceCut[[:space:]]*=[[:space:]]*false' 1
    # ---- P2: the wire hook (one observation per frame iteration, one OnFrame call site, one version reader) ----
    rule "$r" "ExtractMessages makes exactly one frame observation" "$CONNMAN_CPP" 'ObserveFrameLocked\(pnode, cmd, header\.payload_size, buffer\)' 1
    order_rule "$r" "the observation sits after the size refusal and before the partial break" "$CONNMAN_CPP" \
        'IsPayloadSizeAllowedForCommand\(cmd' 'ObserveFrameLocked\(pnode, cmd' 'if \(buffer\.size\(\) < total_size\)'
    rule "$r" "exactly one OnFrame call site on the socket thread" "$CONNMAN_CPP" 'clock->OnFrame\(' 1
    rule "$r" "the handler file never calls OnFrame"         "$BLOCKPROC_CPP" '(->|\.)OnFrame\(' 0
    rule "$r" "nVersion is read by ReadFrameVersion only (one call)" "$CONNMAN_CPP" 'ReadFrameVersion\(pnode->id, buffer\)' 1
    rule "$r" "the payload bytes at 24 are indexed in one place" "$CONNMAN_CPP" 'buffer\[24\]' 1
    rule "$r" "the block / blocktxn minimum comes from the size table" "$CONNMAN_CPP" 'MinPayloadSizeForCommand\(cmd' 1
    # ---- Phase 3 segment 1: the evidence writers ----
    rule "$r" "W1 retired: no peer is credited with OUR best tip"  "$HEADERS_CPP" 'UpdatePeerBestKnownTip\(pending\.peer_id, bestHeight, bestHash\)' 0
    rule "$r" "exactly one E4 commit call site (the headers thread; the cmpctblock handler has its own, counted below)" "$HEADERS_CPP" 'CommitHeadersEvidence\(g_node_context' 1
    rule "$r" "exactly one E4 commit call site in the cmpctblock handler" "$BLOCKPROC_CPP" 'CommitHeadersEvidence\(ctx\.block_tracker' 1
    rule "$r" "the inv handler records each block announcement once" "$NET_CPP" 'g_node_context\.RecordAnnouncement\(' 1
    rule "$r" "the cmpctblock handler records once"                "$BLOCKPROC_CPP" 'ctx\.RecordAnnouncement\(' 1
    order_rule "$r" "cmpctblock records before the already-have return and before admission" "$BLOCKPROC_CPP" \
        'ctx\.RecordAnnouncement\(' '// 5\. ALREADY HAVE \(indexed\)' 'ctx\.MarkCmpctInFlight\(blockHash'
    # ---- Phase 3 segment 2: E1 at the fetcher ----
    rule "$r" "a request or a delivery writes no best_known (the fetcher never commits headers evidence)" "$FETCHER_CPP" 'CommitHeaders\(' 0
    rule "$r" "the fetcher's CPeer write is the delivery's only (selection read-model, not evidence)" "$FETCHER_CPP" 'UpdatePeerBestKnownTip\(' 1
    rule "$r" "exactly one E1 ancestry computation in the fetcher" "$FETCHER_CPP" 'IsAncestorAt\(' 1
    order_rule "$r" "E1: token and hash read, then the tree fact with the clock released, then the transaction" "$FETCHER_CPP"         'BeginWalk\(peer_id\)' 'IsAncestorAt\(' 'AdmitBlock\(height'
    # ---- fold 11: a stamp dies with its key INSIDE the end's own clock transaction (no separate read) ----
    rule "$r" "the clock end keeps no cross-scope epoch record"              "$CLOCK" 'm_ended_epochs' 0
    rule "$r" "the clock end drops a dead stamp in one place (a matched stamp, key absent)" "$CLOCK" 'stamp->matched && !have\)' 1
    # fold 12: the drop is inside Txn::EndAndRelieve's own body, not merely somewhere in the header
    body_rule "$r" "the dead-stamp drop is inside Txn::EndAndRelieve's body (once)" "$CLOCK" '^[[:space:]]*EndResult[[:space:]]+EndAndRelieve[(]' 'stamp->matched && !have\)' 1
    body_rule "$r" "NodeContext::EndSlot makes no clock read before the end (no PreRead)" "$NCTX_CPP" 'NodeContext::EndSlot[(]' 'PreRead' 0
    body_order_rule "$r" "NodeContext::EndSlot: the tracker's end comes before any clock access" "$NCTX_CPP" 'NodeContext::EndSlot[(]' \
        'block_tracker->EndAndRelieve[(]' 'download_clock'
}

self_test() {
    FX="$(mktemp -d)" || exit 2; fx="$FX"
    trap 'rm -rf "$FX"' EXIT
    mkdir -p "$fx/src/net" "$fx/src/node" "$fx/src/core"
    # The clock fixture: the end's body has nested braces, a close brace in a comment and one in a string, so only real brace
    # matching reads the whole body; the drop line sits AFTER all of them. clock_fixture <line in the body> <line in Other()>.
    DROP='if (stamp && stamp->matched && !have) { m_ended.insert(rec); stamp = nullptr; }'
    clock_fixture() {
        printf '%s\n' '#include "uint256.h"' '#include <map>' 'class Clock {' 'public:' 'class Txn {' 'public:' \
            '    EndResult EndAndRelieve(int peer, const uint256& h, const Stamp* stamp, Outcome oc,' \
            '                            const AdmissionToken* tok = nullptr) {' \
            '        // a stray close brace in a comment }' \
            '        const char* s = "}";' \
            '        if (have) { touch(); { nested(); } }' \
            "        $1" \
            '        return r;' \
            '    }' \
            '    void Other() {' \
            "        $2" \
            '    }' \
            '};' '};'
    }
    clock_fixture "$DROP" "" > "$fx/$CLOCK"
    printf '%s\n' 'CBlockTracker::EndInfo NodeContext::EndSlot(int p, const uint256& h)' '{' \
        '    if (block_tracker)' '        return block_tracker->EndAndRelieve(p, h);' \
        '    SlotClock::Txn txn(*download_clock);' '    return info;' '}' \
        'SlotClock::Stamp NodeContext::SynthesizeHandlerStamp(int p, const uint256& h)' '{' \
        '    const auto v = download_clock->PreRead(p, h);' '    return {};' '}' > "$fx/$NCTX_CPP"
    printf 'int tracker;\n' > "$fx/$TRACKER"
    printf 'int coord;\n' > "$fx/$COORD_CPP"
    printf 'static constexpr bool kD5EnforceCut = false;\n' > "$fx/$COORD_H"
    printf 'static constexpr int NUM_BLOCK_WORKERS = 1;\n' > "$fx/$CONNMAN_H"
    printf '%s\n' 'm_headers_worker_thread = std::thread(&CConnman::HeadersWorkerThread, this);' \
        'if (!NetProtocol::IsPayloadSizeAllowedForCommand(cmd, n)) {}' \
        'ObserveFrameLocked(pnode, cmd, header.payload_size, buffer);' \
        'if (buffer.size() < total_size) {}' \
        'cur.off = ReadFrameVersion(pnode->id, buffer);' \
        'x = uint32_t(buffer[24]);' \
        'NetProtocol::MinPayloadSizeForCommand(cmd, m);' \
        'cur.stamp = clock->OnFrame(id, o, p);' > "$fx/$CONNMAN_CPP"
    printf '%s\n' 'ctx.RecordAnnouncement(peer_id, blockHash, k);' \
        '// 5. ALREADY HAVE (indexed).' \
        'switch (ctx.MarkCmpctInFlight(blockHash, peer_id, height, &admission)) {}' \
        'ctx.headers_manager->CommitHeadersEvidence(ctx.block_tracker.get(), peer_id, {hdr}, facts);' > "$fx/$BLOCKPROC_CPP"
    printf '%s\n' 'CommitHeadersEvidence(g_node_context.block_tracker.get(), p, h, f);' > "$fx/$HEADERS_CPP"
    printf '%s\n' 'g_node_context.RecordAnnouncement(peer_id, h, k);' > "$fx/$NET_CPP"
    printf '%s\n' 'const auto w = tracker->BeginWalk(peer_id);' 'announced = hm->IsAncestorAt(w.best_known, height, hash);' \
        'a = tracker->AdmitBlock(height, hash, peer_id);' 'm_peer_manager->UpdatePeerBestKnownTip(peer_id, height, hash);' > "$fx/$FETCHER_CPP"
    echo "self-test: clean fixture must pass"
    FAILS=0; run_rules "$fx" > /dev/null
    if [ "$FAILS" != 0 ]; then echo "SELF-TEST FAIL: clean fixture rejected ($FAILS)"; exit 1; fi
    # the extraction itself: the whole end body (past the nested braces, the commented brace and the string brace), and only it
    eb="$(fn_body "$fx" "$CLOCK" '^[[:space:]]*EndResult[[:space:]]+EndAndRelieve[(]')"
    case "$eb" in *"return r;"*) ;; *) echo "SELF-TEST FAIL: the body extraction stopped before the end of the function"; exit 1 ;; esac
    case "$eb" in *"Other"*) echo "SELF-TEST FAIL: the body extraction ran past the end of the function"; exit 1 ;; esac
    # Fold 13 (N1): the apostrophe rule. A character literal after an identifier character or a prefix, a digit separator inside a number, an apostrophe in a
    # comment and "//" inside a string must not move the end of the body (the old rule read an apostrophe after an alphanumeric as a separator).
    cat > "$fx/lit.cpp" <<'LITEOF'
int Fn(int a) {
    // it's a comment with an apostrophe and a brace }
    /* don't } stop */
    const int big = 1'000'000 + 0x1'FFu;
    const char* sl = "//"; const char* sc = "/* }";
    char c1 = '}'; wchar_t c2 = L'}'; char16_t c3 = u'}'; char32_t c4 = U'}'; char c5 = u8'}';
    if (a) { return'}'; }
    return KEEP;
}
int After() { return PAST; }
LITEOF
    lb="$(fn_body "$fx" "lit.cpp" '^int Fn[(]')"
    case "$lb" in *"KEEP"*) ;; *) echo "SELF-TEST FAIL: a character literal, a digit separator or comment text moved the end of the body (apostrophe rule)"; exit 1 ;; esac
    case "$lb" in *"PAST"*) echo "SELF-TEST FAIL: the body extraction ran past the end of the function (apostrophe rule)"; exit 1 ;; esac
    case "$lb" in *"1'000'000"*"0x1'FFu"*) ;; *) echo "SELF-TEST FAIL: a digit separator was split from its number"; exit 1 ;; esac
    case "$lb" in *'"//"'*) ;; *) echo "SELF-TEST FAIL: a // inside a string was read as a comment"; exit 1 ;; esac
    local n=0 bad=0
    # each doctoring must trip the guard: file, line appended, label
    doctor() {
        local file="$1" line="$2" label="$3"
        cp "$fx/$file" "$fx/$file.orig"
        printf '%s\n' "$line" >> "$fx/$file"
        FAILS=0; run_rules "$fx" > /dev/null
        if [ "$FAILS" = 0 ]; then echo "  SELF-TEST FAIL: '$label' not detected"; bad=$((bad + 1)); else echo "  detected: $label"; fi
        mv "$fx/$file.orig" "$fx/$file"; n=$((n + 1))
    }
    # swap: the whole file is replaced (the body-scoped rules look inside one function, so an appended line cannot trip them)
    doctor_swap() {
        local file="$1" content="$2" label="$3"
        cp "$fx/$file" "$fx/$file.orig"
        printf '%s\n' "$content" > "$fx/$file"
        FAILS=0; run_rules "$fx" > /dev/null
        if [ "$FAILS" = 0 ]; then echo "  SELF-TEST FAIL: '$label' not detected"; bad=$((bad + 1)); else echo "  detected: $label"; fi
        mv "$fx/$file.orig" "$fx/$file"; n=$((n + 1))
    }
    doctor "$CLOCK"       'e.since = std::max(a, b);'                       "since = max in the clock"
    doctor "$TRACKER"     'since = max(x, y);'                              "since = max in the tracker"
    doctor "$COORD_CPP"   'tracker->OnPeerDisconnected(m_blocks_sync_peer);' "dropping reselection call"
    doctor "$TRACKER"     'void OnBlockReceived(const uint256& hash, std::vector<int>* out);' "old release signature"
    doctor "$CLOCK"       '#include "net/block_tracker.h"'                 "node include (quoted)"
    doctor "$CLOCK"       '#include <core/node_context.h>'                  "node include (angle)"
    doctor "$CLOCK"       'std::deque<Req> orphaned_fifo; // orphan'       "orphan FIFO"
    doctor "$CONNMAN_H"   'static constexpr int NUM_BLOCK_WORKERS = 1;'    "second NUM_BLOCK_WORKERS pin (count != 1)"
    doctor "$CONNMAN_CPP" 'm_w2 = std::thread(&CConnman::HeadersWorkerThread, this);' "second headers worker start"
    doctor "$COORD_H"     'static constexpr bool kD5EnforceCut = true;'     "gate flipped"
    doctor "$CONNMAN_CPP" 'ObserveFrameLocked(pnode, cmd, header.payload_size, buffer);' "second frame observation"
    doctor "$CONNMAN_CPP" 'y = clock->OnFrame(a, b, c);'                    "second OnFrame call site"
    doctor "$BLOCKPROC_CPP" 'ctx.download_clock->OnFrame(p, o, nullptr);'    "OnFrame from the handler"
    doctor "$CONNMAN_CPP" 'z = ReadFrameVersion(pnode->id, buffer);'        "second nVersion read"
    doctor "$CONNMAN_CPP" 'w = buffer[24];'                                 "second payload-byte index"
    doctor "$HEADERS_CPP" 'g_node_context.peer_manager->UpdatePeerBestKnownTip(pending.peer_id, bestHeight, bestHash);' "W1 write back"
    doctor "$HEADERS_CPP" 'CommitHeadersEvidence(g_node_context.block_tracker.get(), q, h, f);' "second E4 commit site"
    doctor "$NET_CPP"     'g_node_context.RecordAnnouncement(peer_id, h, k);' "second inv record site"
    doctor "$BLOCKPROC_CPP" 'ctx.RecordAnnouncement(peer_id, h, k);' "second cmpct record site"
    doctor "$BLOCKPROC_CPP" 'ctx.headers_manager->CommitHeadersEvidence(ctx.block_tracker.get(), peer_id, {h2}, f2);' "second cmpct E4 commit site"
    doctor "$FETCHER_CPP" 'tracker->CommitHeaders(peer_id, w, hash, true, true, {}, {}, {}, rep);' "a request credits best_known"
    doctor "$FETCHER_CPP" 'm_peer_manager->UpdatePeerBestKnownTip(peer_id, height, hash);' "second CPeer write in the fetcher"
    doctor "$FETCHER_CPP" 'x = hm->IsAncestorAt(a, b, c);' "second ancestry computation"
    doctor "$CLOCK"       'std::map<EndKey, uint32_t> m_ended_epochs;'      "a cross-scope epoch record returns"
    doctor "$CLOCK"       'if (stamp && stamp->matched && !have) { stamp = nullptr; }' "a second dead-stamp drop"
    # fold 12: the drop must be inside Txn::EndAndRelieve's body. Each of these keeps the header-wide count at 1.
    doctor_swap "$CLOCK" "$(clock_fixture "" "$DROP")" "the drop moved into another function of the header"
    doctor_swap "$CLOCK" "$(clock_fixture "// $DROP" "")" "the drop left only in a comment of the end's body"
    doctor_swap "$CLOCK" "$(printf '%s\n' 'int unrelated;')" "Txn::EndAndRelieve body missing fails closed"
    doctor_swap "$NCTX_CPP" "$(printf '%s\n' 'CBlockTracker::EndInfo NodeContext::EndSlot(int p, const uint256& h)' '{' \
        '    const auto v = download_clock->PreRead(p, h);' '    if (block_tracker)' '        return block_tracker->EndAndRelieve(p, h);' \
        '    return info;' '}')" "EndSlot reads the clock (PreRead) before the end"
    doctor_swap "$NCTX_CPP" "$(printf '%s\n' 'CBlockTracker::EndInfo NodeContext::EndSlot(int p, const uint256& h)' '{' \
        '    SlotClock::Txn txn(*download_clock);' '    if (block_tracker)' '        return block_tracker->EndAndRelieve(p, h);' \
        '    return info;' '}')" "EndSlot touches the clock before the tracker's end"
    doctor_swap "$NCTX_CPP" "$(printf '%s\n' 'int unrelated;')" "EndSlot body missing fails closed"
    # a missing instrument must fail closed
    mv "$fx/$CONNMAN_H" "$fx/$CONNMAN_H.gone"
    FAILS=0; run_rules "$fx" > /dev/null
    if [ "$FAILS" = 0 ]; then echo "  SELF-TEST FAIL: missing file not detected"; bad=$((bad + 1)); else echo "  detected: missing file fails closed"; fi
    mv "$fx/$CONNMAN_H.gone" "$fx/$CONNMAN_H"
    if [ "$bad" != 0 ]; then echo "===== D5 source guards self-test: FAIL ($bad) ====="; exit 1; fi
    echo "===== D5 source guards self-test: OK ($n doctorings + missing-file) ====="
}

if [ "${1:-}" = "--self-test" ]; then self_test; exit 0; fi
echo "D5 source guards on $LIVE_ROOT"
FAILS=0
run_rules "$LIVE_ROOT"
if [ "$FAILS" != 0 ]; then echo "===== D5 source guards: FAIL ($FAILS) ====="; exit 1; fi
echo "===== D5 source guards: CLEAN ====="
