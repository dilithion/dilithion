#!/usr/bin/env bash
# Census: a tripwire for the places the RPC server creates a page session token.
#
# A session token stands for the node's configured RPC credential. The rules
# below pin the shape of today's code as TEXT, so a change to how a page gets a
# token shows up as a red run and is a deliberate edit of this script. This is a
# text guard, not a proof: what it does and does not catch is the two measured
# lists below, and each item names the fixture in --self-test that proves it.
# A change to how tokens are handed out needs review of the gate
# (rpc::CheckTokenPageGate and its callers), not reliance on this script.
#
# Every regular file under src/ is read, whatever its extension (src/test/ is
# skipped). Identifiers match as whole words only. Block structure is inferred
# from four-space indentation, never from the compiler.
#
#   Rule 1 (the mint). The word `Mint` occurs exactly three times: the declaration
#     in src/rpc/host_validator.h, the definition in src/rpc/host_validator.cpp,
#     and one exact line in src/rpc/server.cpp that sits inside
#     CRPCServer::MintPageToken (a copy of that line in another function fails).
#     Comment text is skipped only for a line that is nothing but a comment or a
#     block comment that opens at the start of a line.
#
#   Rule 2 (the helper and the gate). The word `MintPageToken` is read on the RAW
#     line (comments included). Its declaration (src/rpc/server.h) and definition
#     (src/rpc/server.cpp) are exempt by their exact text. Every other occurrence
#     is a use, and the uses are exactly three, all in src/rpc/server.cpp: two in
#     CRPCServer::HandleClient (the two pages) and one in the test seam
#     MintSessionTokenForTest. In HandleClient a use needs a COMPLETE GATE IN FORCE:
#     the exact lines `const rpc::TokenPageGate gate = rpc::CheckTokenPageGate(`,
#     the exact argument line, `if (gate != rpc::TokenPageGate::Allowed) {`, and a
#     block that contains a line `return;` at the block's indent and ends at a
#     line `}` at the block's indent. The gate is in force from the end of that
#     block until a code line with a smaller indent closes the block it sits in
#     (a bare `{ }` block directly around the gate, as the wallet page has, does
#     not end it). A gate that is in a comment, or under any #if / #ifdef / #ifndef
#     that the function itself is not under, is not a gate.
#
#   Rule 3 (the seam). `MintSessionTokenForTest` occurs exactly twice in non-test
#     sources: its declaration (src/rpc/server.h) and its definition
#     (src/rpc/server.cpp).
#
#   Rule 4 (the store's list). In src/rpc/host_validator.h and .cpp the word
#     `m_tokens` appears only on its declaration line and inside the four
#     functions SessionTokenStore::Mint, Validate, PruneExpired and Size (by their
#     exact first lines). A write to it (push_back, emplace, insert, assign,
#     resize, swap, `=`, back_inserter) is allowed only as the one exact push line
#     in Mint and the exact `m_tokens.swap(live);` line in Mint and PruneExpired;
#     the local list `live` is written only by the one exact prune line.
#
# FAILS THE GUARD (measured: each has a negative fixture in --self-test that fails
# for its own reason; the fixture name is in brackets):
#   - a call of the test seam, or a qualified, dereferenced, spaced or class-scoped
#     call of the mint or the helper, in a file or function that is not pinned
#     [r1 r2 r3 r4a r4b r5 r6 r7 r8 r9a r9b o1 o2 o3 o4 o6 o7]
#   - a page call with no complete gate before it, a gate whose verdict is dropped,
#     compared the wrong way, called with other arguments, or whose refusal block
#     does not return (the return nested deeper, in a comment, or under #if 0)
#     [r10a r10b r10c r10d r10e r10f n10 o5 n4]
#   - a third use inside HandleClient, or a third page with its own gate [o8 n9]
#   - a gate that is inside a block comment (also with CRLF), under #if 0, under a
#     build option, under a run-time or never-true condition (also with the brace
#     on its own line, or after a lone brace that is not one level out), or in a block
#     the call is not in, or a gate whose opening lines are in a comment [n1 n1b n1c n1d
#     n2 n2b n2c n2d
#     n3 n3b n3c n3d n5]
#   - a gate in another function above HandleClient [n11]
#   - the one store call moved into a helper or a lambda [n6 n6b]
#   - the helper's declaration text in another file [n12]
#   - a second way into the store's list: a new store method, a sibling that Mint
#     delegates to, a write or swap in a pinned function, a second push in Mint,
#     an extra write to the refill list [n7 n7b n8 n8b n8c n8d n8e n8f]
#   - a scan that itself fails (a failing find, xargs or awk) [s1]
#   - any one pinned site missing, so each expected count is proven: MINT_DECL,
#     MINT_DEF, MINT_CALL, MPT_DECL, MPT_DEF, MPT_CALL_PAGE, MPT_CALL_SEAM, MST_DECL,
#     MST_DEF, STORE_DECL, STORE_PUSH, STORE_SWAP, STORE_PRUNE [c1 to c13, in that order]
# Shapes that must PASS: the wallet page's bare-block gate, CRLF source, names that
# merely contain the word, the whole function under one build option, preprocessor
# lines between the gate and the call, trailing blanks [p1 p2 p3 p4 p5 p6].
#
# NOT COVERED: RETURNS 0 (measured: each has a fixture in --self-test that asserts
# the guard returns 0 on it, so this list cannot drift from behaviour; if the guard
# is changed to catch one, the self-test says so and the line moves up):
#   - a token a gated page keeps or copies in a member, served by another page [z1]
#   - a callable (lambda, std::function) made behind a gate and called elsewhere [z2]
#   - the configured credential itself written into a page [z3]
#   - a new token class with its own store [z4]
#   - the body of rpc::CheckTokenPageGate losing its checks [z5]
#   - a variable named like a gate argument, declared just before the gate [z6]
#   - a refusal block that reaches `return;` on only some paths: a `return;` under
#     an unbraced condition at the block's indent, a conditional goto before it
#     [z7a z7b]
#   - a name hidden by a macro: token pasting, or a #define put in place of the
#     gated call and used by another page [z8a z8b]
#   - a name split by a backslash-newline [z9a]
#   - comment state the scanner tracks differently from the compiler: a raw-string
#     line starting with /*, a // comment continued by a backslash, a block comment
#     that opens after code on the same line [z9b z9c z9d]
#   - files under src/test/ and files outside src/ [z10a z10b]
#   - symbolic links (not followed; the fixture is skipped on a host where ln -s
#     copies) [z11]
#   - source that is not UTF-8/ASCII, for example UTF-16 [z12]
#   - an alias of the token list inside one of the four store functions [z13]
#   - a gate nested in a condition but indented as if it were not [z14]
#   - a gate argument reassigned just before the gate (`clientIP = "127.0.0.1";`) [z15]
#     (the census cannot see it; HandleClient now declares clientIP and request
#     const, so the compiler refuses the edit)
#
#   scripts/check_token_mint_census.sh                      check the tree
#   scripts/check_token_mint_census.sh --self-test          run the fixtures, then check
#   scripts/check_token_mint_census.sh --make-fixtures DIR  write the fixture trees under DIR
#
# Exit 0 = all rules hold; 1 = a rule failed; 2 = the self-test failed. A failure
# prints each finding as `FAIL file:line rule N: what was found`, then one remedy
# sentence per rule hit. Runs under bash 3.2 and BSD tools: no associative arrays
# in bash, no mapfile, no case-changing expansions, no sed, no GNU-only xargs flags;
# the awk program uses POSIX character classes (not mawk 1.3.3). Source files may
# have CRLF line ends.
set -u
cd "$(dirname "$0")/.." || exit 2
export LC_ALL=C

AWKF=$(mktemp "${TMPDIR:-/tmp}/mintcensus.XXXXXX") || exit 2
trap 'rm -f "$AWKF"' EXIT

census_awk() {
    cat <<'EOF'
function rel(f) {
    if (index(f, root "/") == 1) return substr(f, length(root) + 2)
    return f
}
# Number of whole-identifier occurrences of name in s.
function countId(s, name,    c, t) {
    if (index(s, name) == 0) return 0
    c = 0
    while (match(s, /[A-Za-z0-9_]+/)) {
        t = substr(s, RSTART, RLENGTH)
        if (t == name) c++
        s = substr(s, RSTART + RLENGTH)
    }
    return c
}
# Drop comment-only lines and block comments that open at the start of a line.
# Keeps the state of an open block comment in inblk. Call once per line.
function stripc(s,    p, q) {
    while (1) {
        if (inblk) {
            p = index(s, "*/")
            if (p == 0) return ""
            s = substr(s, p + 2); inblk = 0
            continue
        }
        sub(/^[[:space:]]+/, "", s)
        if (substr(s, 1, 2) == "//") return ""
        if (substr(s, 1, 2) == "/*") {
            q = substr(s, 3)
            p = index(q, "*/")
            if (p == 0) { inblk = 1; return "" }
            s = substr(q, p + 2)
            continue
        }
        return s
    }
}
BEGIN {
    hcfn = "void CRPCServer::HandleClient(int clientSocket) {"
    seamfn = "std::string CRPCServer::MintSessionTokenForTest() {"
    mptfn = "std::string CRPCServer::MintPageToken() {"
    storemint = "std::string SessionTokenStore::Mint(const std::vector<uint8_t>& randomBytes, int64_t nowUnix) {"
    storefns[storemint] = 1
    storefns["bool SessionTokenStore::Validate(const std::string& token, int64_t nowUnix) const {"] = 1
    prunefn = "void SessionTokenStore::PruneExpired(int64_t nowUnix) {"
    storefns[prunefn] = 1
    storefns["size_t SessionTokenStore::Size() const {"] = 1
}
FNR == 1 { fn = ""; glive = 0; gstate = 0; inblk = 0; pp = 0; fnpp = 0; prevcode = ""; pprevcode = ""; prevind = 0; r = rel(FILENAME) }
{
    raw = $0; sub(/\r$/, "", raw)
    line = raw; sub(/[[:space:]]+$/, "", line)
    where = r ":" FNR

    code = stripc(line)
    ispp = (code ~ /^#/)
    if (code ~ /^#[[:space:]]*if/) pp++
    else if (code ~ /^#[[:space:]]*endif/) pp--
    iscode = (code != "" && !ispp)
    # ccode: the code with a trailing // comment cut and the ends trimmed, for
    # the block-shape tests only (a `//` inside a string only makes those tests stricter).
    ccode = code; sub(/[[:space:]]*\/\/.*$/, "", ccode); sub(/[[:space:]]+$/, "", ccode)
    match(line, /^[[:space:]]*/); lind = RLENGTH

    # (A gate in force ends at the first code line with a smaller indent, and a
    # function line or a closing brace in column 0 is one, so no reset is needed here.)
    if (line ~ /^[^[:space:]}{#\/*]/) { fn = line; fnpp = pp; gstate = 0 }
    if (line ~ /^}/) { fn = ""; gstate = 0 }

    # A complete gate stays in force only while the block it sits in is open.
    # A bare { } block around the gate does not end it; any other closer does.
    if (glive && gstate == 0 && iscode && lind < gind) {
        if (gbare && lind == gind - 4 && ccode == "}") { gind = lind; gbare = 0 }
        else glive = 0
    }

    # ---- complete-gate recogniser (state machine) ----
    if (gstate == 1) {
        if (line ~ /^[[:space:]]+m_publicAPI, clientIP, m_hostValidatorReady, m_hostValidator, request\);$/) gstate = 2
        else { gstate = 0; print "BAD2 " where ": gate called with other arguments: " raw }
    } else if (gstate == 2) {
        if (line ~ /^[[:space:]]*if \(gate != rpc::TokenPageGate::Allowed\) \{$/) {
            match(line, /^[[:space:]]*/); ind = substr(line, 1, RLENGTH); gstate = 3; sawret = 0
        } else { gstate = 0; print "BAD2 " where ": gate verdict is not checked: " raw }
    } else if (gstate == 3) {
        if (iscode && pp == gpp && line == ind "    return;") sawret = 1
        if (line == ind "}") {
            if (!sawret) print "BAD2 " where ": gate refusal block does not return"
            else if (pp != fnpp || gpp != fnpp) print "BAD2 " where ": gate sits under a preprocessor conditional"
            else { glive = 1; gind = length(ind); gbare = gbare0 }
            gstate = 0
        }
    } else if (iscode && line ~ /^[[:space:]]*const rpc::TokenPageGate gate = rpc::CheckTokenPageGate\($/) {
        # A bare { } block around the gate: the previous code line is a lone `{` one
        # level out, and the line before that ends a statement or a block (so the
        # brace is not the body of an `if (...)`, `else` or loop written on its own line).
        gstate = 1; gpp = pp
        gbare0 = (prevcode == "{" && prevind == lind - 4 && (pprevcode == "" || pprevcode ~ /[;{}]$/))
    }
    if (iscode) { pprevcode = prevcode; prevcode = ccode; prevind = lind }

    # ---- rule 1: the mint ----
    c = countId(code, "Mint")
    if (c > 0) {
        tag = ""
        if (c == 1) {
            if (r == "src/rpc/host_validator.h" && code ~ /^std::string Mint\(const std::vector<uint8_t>& randomBytes, int64_t nowUnix\);$/) tag = "MINT_DECL"
            else if (r == "src/rpc/host_validator.cpp" && code ~ /^std::string SessionTokenStore::Mint\(const std::vector<uint8_t>& randomBytes, int64_t nowUnix\) \{$/) tag = "MINT_DEF"
            else if (r == "src/rpc/server.cpp" && fn == mptfn && code ~ /^return m_sessionTokens->Mint\(tok_bytes, static_cast<int64_t>\(time\(nullptr\)\)\);$/) tag = "MINT_CALL"
        }
        if (tag != "") print tag " " where
        else print "BAD1 " where ": unexpected Mint: " raw
    }

    # ---- rule 2: the helper and the gate ----
    c = countId(raw, "MintPageToken")
    if (c > 0) {
        if (c == 1 && r == "src/rpc/server.h" && line ~ /^[[:space:]]+std::string MintPageToken\(\);$/) print "MPT_DECL " where
        else if (c == 1 && r == "src/rpc/server.cpp" && line == "std::string CRPCServer::MintPageToken() {") print "MPT_DEF " where
        else {
            for (i = 0; i < c; i++) {
                if (r != "src/rpc/server.cpp") print "BAD2 " where ": MintPageToken call outside src/rpc/server.cpp: " raw
                else if (fn == seamfn) print "MPT_CALL_SEAM " where
                else if (fn == hcfn) {
                    if (!glive) print "BAD2 " where ": MintPageToken call with no complete gate in force (none before it in the same block): " raw
                    else print "MPT_CALL_PAGE " where
                } else print "BAD2 " where ": MintPageToken call in a function that is not pinned (" fn "): " raw
            }
        }
    }

    # ---- rule 4: the store's own list ----
    if (r == "src/rpc/host_validator.cpp" && (fn in storefns) && countId(code, "live") > 0 && \
        (code ~ /live\.(push_back|emplace_back|emplace|insert|assign|resize|swap)[[:space:]]*\(/ || code ~ /live[[:space:]]*=[^=]/)) {
        if (code ~ /^for \(auto& e : m_tokens\) if \(e\.expiresAt > nowUnix\) live\.push_back\(e\);$/) print "STORE_PRUNE " where
        else print "BAD4 " where ": the local list that refills the token list is written outside its one pinned line: " raw
    }
    if ((r == "src/rpc/host_validator.cpp" || r == "src/rpc/host_validator.h") && countId(code, "m_tokens") > 0) {
        if (r == "src/rpc/host_validator.h" && code ~ /^std::vector<Entry> m_tokens;/) print "STORE_DECL " where
        else if (r == "src/rpc/host_validator.cpp" && (fn in storefns)) {
            if (code ~ /m_tokens\.(push_back|emplace_back|emplace|insert|assign|resize|swap)[[:space:]]*\(/ || code ~ /m_tokens[[:space:]]*=[^=]/ || code ~ /back_inserter\([[:space:]]*m_tokens/) {
                if (fn == storemint && code ~ /^m_tokens\.push_back\(Entry\{token, nowUnix \+ m_ttl\}\);$/) print "STORE_PUSH " where
                else if ((fn == storemint || fn == prunefn) && code ~ /^m_tokens\.swap\(live\);$/) print "STORE_SWAP " where
                else print "BAD4 " where ": the token list is written outside its pinned lines: " raw
            }
        } else print "BAD4 " where ": the token list is used outside the pinned store functions (" fn "): " raw
    }

    # ---- rule 3: the seam ----
    c = countId(raw, "MintSessionTokenForTest")
    if (c > 0) {
        if (c == 1 && r == "src/rpc/server.h" && line ~ /^[[:space:]]+std::string MintSessionTokenForTest\(\);$/) print "MST_DECL " where
        else if (c == 1 && r == "src/rpc/server.cpp" && line == seamfn) print "MST_DEF " where
        else print "BAD3 " where ": MintSessionTokenForTest outside its declaration and definition: " raw
    }
}
EOF
}
census_awk > "$AWKF"

# Print every production source file under $1/src (any extension), one per line.
list_sources() {
    find "$1/src" -type f -not -path "$1/src/test/*" 2>/dev/null | sort
}

# Prints one row per tagged site and one BAD row per violation. A scan that
# itself fails (find, xargs or awk) is a failure, never an empty pass.
# CENSUS_AWK_BIN exists so the self-test can prove that.
census_rows() {
    set -o pipefail
    list_sources "$1" | tr '\n' '\0' | xargs -0 "${CENSUS_AWK_BIN:-awk}" -v root="$1" -f "$AWKF"
}

# One sentence per rule: what to do when the rule fails.
remedy() {
    case "$1" in
        1) echo "if this is an unrelated use of the word Mint, reword or rename it; if it is a new way to create a page session token, it must go through MintPageToken() behind the page gate instead." ;;
        2) echo "if this is a new gated page, give it its own complete gate directly before its MintPageToken() call in CRPCServer::HandleClient and change the expected MPT_CALL_PAGE count in this script in the same commit; if not, the mint must move behind the gate." ;;
        3) echo "MintSessionTokenForTest is for tests only: remove the use from production code, or move it under src/test/." ;;
        4) echo "the store's token list is written only by the pinned lines of SessionTokenStore; a new way to add a token needs its own review of who may receive it, not an edit here alone." ;;
        5) echo "the scan itself did not run to the end (find, xargs or awk failed): fix the environment and run it again; nothing was checked." ;;
    esac
}

# check_tree ROOT: 0 = all rules hold, 1 = a rule failed. Prints, for each
# failure, where it is (file:line), which rule, and then the remedy for each rule hit.
check_tree() {
    local root="$1" rows bad counts rc=0 hit=" " row tag rest loc msg n
    if ! rows=$(census_rows "$root"); then
        echo "check_token_mint_census: FAIL (whole tree) rule 5: the scan failed"
        hit="$hit 5 "
        rc=1
    fi
    bad=$(printf '%s\n' "$rows" | grep '^BAD')
    if [ -n "$bad" ]; then
        echo "check_token_mint_census: the pinned token-minting shape does not hold"
        while IFS= read -r row; do
            tag=${row%% *}; rest=${row#* }; n=${tag#BAD}
            loc=${rest%%: *}; msg=${rest#*: }
            echo "  FAIL $loc rule $n: $msg"
            case "$hit" in *" $n "*) ;; *) hit="$hit$n " ;; esac
        done <<EOF2
$bad
EOF2
        rc=1
    fi
    # TAG:expected-count:rule, one awk pass over the rows
    counts=$(printf '%s\n' "$rows" | awk -v spec="MINT_DECL:1:1 MINT_DEF:1:1 MINT_CALL:1:1 MPT_DECL:1:2 MPT_DEF:1:2 MPT_CALL_PAGE:2:2 MPT_CALL_SEAM:1:2 MST_DECL:1:3 MST_DEF:1:3 STORE_DECL:1:4 STORE_PUSH:1:4 STORE_SWAP:2:4 STORE_PRUNE:2:4" '
        { n[$1]++ }
        END {
            k = split(spec, a, " ")
            for (i = 1; i <= k; i++) {
                split(a[i], p, ":")
                got = n[p[1]] + 0
                if (got != p[2]) print p[3] " " p[1] " " p[2] " " got
            }
        }')
    if [ -n "$counts" ]; then
        while read -r n tag want got; do
            echo "  FAIL (whole tree) rule $n: expected exactly $want $tag row(s), found $got"
            case "$hit" in *" $n "*) ;; *) hit="$hit$n " ;; esac
        done <<EOF2
$counts
EOF2
        rc=1
    fi
    if [ $rc -ne 0 ]; then
        for n in 1 2 3 4 5; do
            case "$hit" in *" $n "*) echo "  remedy (rule $n): $(remedy $n)" ;; esac
        done
        echo "  Every non-test file under src/ is read, editor backups and merge leftovers (*.orig) included: delete them."
        echo "  A change to how tokens are handed out needs review of the gate, not reliance on this script."
        echo "  Do not relax a rule to get a green run."
    fi
    return $rc
}

# ---------------------------------------------------------------- fixtures
#
# Three lists drive the self-test, each name a tree built under one directory:
#   NEG_FIXTURES   name:text   the guard must FAIL, and its output must show the text
#   POS_FIXTURES   name        the guard must pass (shapes that are allowed)
#   ZERO_FIXTURES  name        the guard must return 0 on a shape it does NOT cover;
#                              each one is a line of the header's "NOT covered" list
# Each tree is the good tree plus one change, so a fixture cannot pass or fail
# for an unrelated reason.

GOOD_GATE=$'        const rpc::TokenPageGate gate = rpc::CheckTokenPageGate(\n            m_publicAPI, clientIP, m_hostValidatorReady, m_hostValidator, request);\n        if (gate != rpc::TokenPageGate::Allowed) {\n            send_response_and_cleanup(refusal);\n            return;\n        }'
DEFAULT_P2CALL='        const std::string token = MintPageToken();'

# indent4 TEXT : every line of TEXT indented four more spaces.
indent4() { printf '%s\n' "$1" | awk '{ print "    " $0 }'; }

# to_crlf FILE : rewrite FILE with CRLF line ends.
to_crlf() { awk '{ printf "%s\r\n", $0 }' "$1" > "$1.crlf" && mv "$1.crlf" "$1"; }

# write_server_cpp ROOT GATE2 [GATE1]: the real shape of server.cpp. GATE2 is the
# text placed before the second page's mint, GATE1 the first page's gate (the
# good gate if absent). P2CALL, if set, replaces the second page's call line.
write_server_cpp() {
    {
        cat <<'EOF'
void CRPCServer::HandleClient(int clientSocket) {
    if (page_one) {
EOF
        printf '%s\n' "${3-$GOOD_GATE}"
        cat <<'EOF'
        std::string token;
        token = MintPageToken();
    }
    if (page_two) {
EOF
        printf '%s\n' "$2"
        printf '%s\n' "${P2CALL-$DEFAULT_P2CALL}"
        cat <<'EOF'
    }
}

std::string CRPCServer::MintPageToken() {
    if (!m_sessionTokens) return "";
    std::vector<uint8_t> tok_bytes(32);
    return m_sessionTokens->Mint(tok_bytes, static_cast<int64_t>(time(nullptr)));
}

std::string CRPCServer::MintSessionTokenForTest() {
    return MintPageToken();
}
EOF
    } > "$1/src/rpc/server.cpp"
}

# Build a minimal good tree under $1, as the real one is shaped.
make_good_tree() {
    mkdir -p "$1/src/rpc" "$1/src/test" "$1/src/api"
    write_server_cpp "$1" "$GOOD_GATE"
    cat > "$1/src/rpc/server.h" <<'EOF'
    /**
     * The ONE place a page session token is created ("" if none can be).
     * Callers have already passed rpc::CheckTokenPageGate.
     */
    std::string MintPageToken();

    /** Mint a same-origin session token exactly as GET /wallet does ("" if unavailable). */
    std::string MintSessionTokenForTest();
EOF
    cat > "$1/src/rpc/host_validator.h" <<'EOF'
    /**
     * Mint a fresh token from caller-supplied cryptographically-strong random
     * bytes. Returns the hex token and records it.
     */
    std::string Mint(const std::vector<uint8_t>& randomBytes, int64_t nowUnix);
    std::vector<Entry> m_tokens;  // insertion-ordered; prune from front
EOF
    cat > "$1/src/rpc/host_validator.cpp" <<'EOF'
std::string SessionTokenStore::Mint(const std::vector<uint8_t>& randomBytes, int64_t nowUnix) {
    if (randomBytes.size() < 16) return std::string();
    std::string token;
    {
        std::vector<Entry> live;
        live.reserve(m_tokens.size());
        for (auto& e : m_tokens) if (e.expiresAt > nowUnix) live.push_back(e);
        m_tokens.swap(live);
    }
    m_tokens.push_back(Entry{token, nowUnix + m_ttl});
    return token;
}

bool SessionTokenStore::Validate(const std::string& token, int64_t nowUnix) const {
    for (const auto& e : m_tokens) {
        if (e.expiresAt > nowUnix) return true;
    }
    return false;
}

void SessionTokenStore::PruneExpired(int64_t nowUnix) {
    std::vector<Entry> live;
    live.reserve(m_tokens.size());
    for (auto& e : m_tokens) if (e.expiresAt > nowUnix) live.push_back(e);
    m_tokens.swap(live);
}

size_t SessionTokenStore::Size() const {
    return m_tokens.size();
}
EOF
    printf '// a comment-only line: x->Mint(1) is not code\n' > "$1/src/api/other.cpp"
    printf 'x.Mint(1); MintPageToken(); MintSessionTokenForTest();\n' > "$1/src/test/t.cpp"
}

# drop_first FILE TEXT: remove the first line that contains TEXT (a fixed string).
drop_first() { awk -v pat="$2" '!done && index($0, pat) { done = 1; next } { print }' "$1" > "$1.new" && mv "$1.new" "$1"; }

# add_file ROOT RELPATH LINE...: write the lines to ROOT/RELPATH (append).
add_file() {
    local root="$1" p="$2"
    shift 2
    mkdir -p "$(dirname "$root/$p")"
    printf '%s\n' "$@" >> "$root/$p"
}

# mk DIR NAME: a fresh copy of the good tree at DIR/NAME.
mk() { make_good_tree "$1/$2"; }

# The negative fixtures, each with the text its output must show. r1-r10c are the
# round-2 rows, o1-o8 the shapes the first version caught, n1-n12 the round-3
# shapes and the guard's own parts, s1 a failing scan.
NEG_FIXTURES="
r1:outside its declaration and definition
r2:not pinned
r3:not pinned
r4a:not pinned
r4b:unexpected Mint
r5:unexpected Mint
r6:unexpected Mint
r7:unexpected Mint
r8:unexpected Mint
r9a:not pinned
r9b:outside src/rpc/server.cpp
r10a:no complete gate
r10b:other arguments
r10c:does not return
r10d:does not return
r10e:does not return
r10f:does not return
o1:unexpected Mint
o2:unexpected Mint
o3:not pinned
o4:not pinned
o5:no complete gate
o6:outside src/rpc/server.cpp
o7:unexpected Mint
o8:expected exactly 2 MPT_CALL_PAGE
n1:no complete gate
n1b:no complete gate
n1c:no complete gate
n2:preprocessor conditional
n2b:preprocessor conditional
n2c:preprocessor conditional
n2d:preprocessor conditional
n3:no complete gate
n3b:no complete gate
n3c:no complete gate
n4:no complete gate
n5:no complete gate
n6:unexpected Mint
n6b:unexpected Mint
n7:used outside the pinned store functions
n7b:used outside the pinned store functions
n8:written outside its pinned lines
n8b:written outside its pinned lines
n8c:written outside its pinned lines
n8d:local list that refills
n8e:written outside its pinned lines
n8f:written outside its pinned lines
n1d:no complete gate
n3d:no complete gate
n9:expected exactly 2 MPT_CALL_PAGE
n10:gate verdict is not checked
n11:no complete gate
n12:outside src/rpc/server.cpp
s1:the scan failed
c1:expected exactly 1 MINT_DECL
c2:expected exactly 1 MINT_DEF
c3:expected exactly 1 MINT_CALL
c4:expected exactly 1 MPT_DECL
c5:expected exactly 1 MPT_DEF
c6:expected exactly 2 MPT_CALL_PAGE
c7:expected exactly 1 MPT_CALL_SEAM
c8:expected exactly 1 MST_DECL
c9:expected exactly 1 MST_DEF
c10:expected exactly 1 STORE_DECL
c11:expected exactly 1 STORE_PUSH
c12:expected exactly 2 STORE_SWAP
c13:expected exactly 2 STORE_PRUNE
"

# Shapes that must PASS: the real wallet page's shape (a bare block around the
# gate), the whole tree with CRLF line ends, and a name that only contains the word.
POS_FIXTURES="
p1
p2
p3
p4
p5
p6
"

# Shapes the guard does NOT catch and must keep returning 0 on. The header's
# "NOT covered" list names each one; if the guard is ever made to catch one, the
# self-test fails here and the header line moves to "Fails the guard".
ZERO_FIXTURES="
z1
z2
z3
z4
z5
z6
z7a
z7b
z8a
z8b
z9a
z9b
z9c
z9d
z10a
z10b
z11
z12
z13
z14
z15
"

# make_negatives DIR: every negative fixture as DIR/NAME.
make_negatives() {
    local d="$1" g
    # ---- round 2, row 1: a caller of the test seam in production code
    mk "$d" r1
    add_file "$d/r1" src/rpc/extra.cpp 'void F() {' '    const std::string token = MintSessionTokenForTest();' '}'
    # row 2: a qualified call
    mk "$d" r2
    add_file "$d/r2" src/rpc/server.cpp '' 'void CRPCServer::ServeNewPage(int s)' '{' '    const std::string token = CRPCServer::MintPageToken();' '}'
    # row 3: a dereference assignment that starts with a star
    mk "$d" r3
    add_file "$d/r3" src/rpc/server.cpp '' 'void CRPCServer::ServeNewPage(std::string* tokenOut)' '{' '*tokenOut = MintPageToken();' '}'
    # row 4: a string with // before the call, both spellings
    mk "$d" r4a
    add_file "$d/r4a" src/rpc/server.cpp '' 'void CRPCServer::ServeNewPage(int s)' '{' '    const std::string link = "http://127.0.0.1/?t=" + MintPageToken();' '}'
    mk "$d" r4b
    add_file "$d/r4b" src/rpc/server.cpp '' 'void CRPCServer::ServeNewPage(int s)' '{' '    const std::string link = "http://127.0.0.1/?t=" + m_sessionTokens->Mint(b, 0);' '}'
    # row 5: a class-qualified member call
    mk "$d" r5
    add_file "$d/r5" src/rpc/extra.cpp 'std::string F() {' '    return m_sessionTokens->SessionTokenStore::Mint(b, 0);' '}'
    # row 6: a space after the arrow
    mk "$d" r6
    add_file "$d/r6" src/rpc/extra.cpp 'std::string F() {' '    return m_sessionTokens-> Mint(b, 0);' '}'
    # row 7: a new method inside the store that calls Mint unqualified
    mk "$d" r7
    add_file "$d/r7" src/rpc/host_validator.cpp 'std::string SessionTokenStore::Issue(const std::vector<uint8_t>& b, int64_t now) { return Mint(b, now); }'
    # row 8: a mint in an include file that is not .cpp or .h
    mk "$d" r8
    add_file "$d/r8" src/rpc/server_pages.inc 'static std::string Page() { return m_sessionTokens->Mint(b, 0); }'
    # row 9: member definitions inside a struct body, one with the gate, one with the call
    mk "$d" r9a
    add_file "$d/r9a" src/rpc/server.cpp '' 'struct PageServer {' '    void A() {' '        auto g = rpc::CheckTokenPageGate(a, b);' '    }' '    void B() {' '        s.MintPageToken();' '    }' '};'
    mk "$d" r9b
    add_file "$d/r9b" src/rpc/other_pages.cpp 'struct PageServer {' '    void A() {' '        auto g = rpc::CheckTokenPageGate(a, b);' '    }' '    void B() {' '        s.MintPageToken();' '    }' '};'
    # row 10: the verdict is discarded; the gate is called with literal arguments; the refusal block falls through
    mk "$d" r10a
    write_server_cpp "$d/r10a" $'        (void)rpc::CheckTokenPageGate(m_publicAPI, clientIP, m_hostValidatorReady, m_hostValidator, request);'
    mk "$d" r10b
    write_server_cpp "$d/r10b" $'        const rpc::TokenPageGate gate = rpc::CheckTokenPageGate(\n            false, "127.0.0.1", true, m_hostValidator, "GET / HTTP/1.1\\r\\nHost: localhost\\r\\n\\r\\n");\n        if (gate != rpc::TokenPageGate::Allowed) {\n            return;\n        }'
    mk "$d" r10c
    write_server_cpp "$d/r10c" $'        const rpc::TokenPageGate gate = rpc::CheckTokenPageGate(\n            m_publicAPI, clientIP, m_hostValidatorReady, m_hostValidator, request);\n        if (gate != rpc::TokenPageGate::Allowed) {\n            send_response_and_cleanup(refusal);\n        }'
    mk "$d" r10d  # the return is nested one level deeper, under a condition
    write_server_cpp "$d/r10d" $'        const rpc::TokenPageGate gate = rpc::CheckTokenPageGate(\n            m_publicAPI, clientIP, m_hostValidatorReady, m_hostValidator, request);\n        if (gate != rpc::TokenPageGate::Allowed) {\n            if (never) {\n                return;\n            }\n        }'
    mk "$d" r10e  # the return is inside a block comment
    write_server_cpp "$d/r10e" $'        const rpc::TokenPageGate gate = rpc::CheckTokenPageGate(\n            m_publicAPI, clientIP, m_hostValidatorReady, m_hostValidator, request);\n        if (gate != rpc::TokenPageGate::Allowed) {\n            /*\n            return;\n            */\n        }'
    mk "$d" r10f  # the return is under a disabled preprocessor block
    write_server_cpp "$d/r10f" $'        const rpc::TokenPageGate gate = rpc::CheckTokenPageGate(\n            m_publicAPI, clientIP, m_hostValidatorReady, m_hostValidator, request);\n        if (gate != rpc::TokenPageGate::Allowed) {\n#if 0\n            return;\n#endif\n        }'
    # ---- the shapes the first version of this guard already caught
    mk "$d" o1
    add_file "$d/o1" src/api/http_server.cpp 'void F() { m_t->Mint(b, 1); }'
    mk "$d" o2
    add_file "$d/o2" src/rpc/extra.cpp 'void F(SessionTokenStore& store) {' '    store.Mint(b, 1);' '}'
    mk "$d" o3
    add_file "$d/o3" src/rpc/server.cpp '' 'void CRPCServer::ServeNewPage(int s)' '{' '    const std::string token = MintPageToken();' '}'
    mk "$d" o4
    add_file "$d/o4" src/rpc/server.cpp '' 'void CRPCServer::Elsewhere(int s)' '{' '    auto g = rpc::CheckTokenPageGate(a, b);' '}' '' 'void CRPCServer::ServeNewPage(int s)' '{' '    const std::string token = MintPageToken();' '}'
    mk "$d" o5   # two mints, one gate
    write_server_cpp "$d/o5" ''
    mk "$d" o6   # a call from a header
    add_file "$d/o6" src/rpc/extra.h 'inline void F() { MintPageToken(); }'
    mk "$d" o7   # two mints on one line, in a file that is not pinned
    add_file "$d/o7" src/rpc/two.cpp 'void F() { a->Mint(1); b->Mint(2); }'
    mk "$d" o8   # a third mint inside HandleClient, in the block of an existing gate: only the count sees it
    write_server_cpp "$d/o8" "$GOOD_GATE"$'\n        const std::string again = MintPageToken();'
    # ---- round 3: the gate text is there but is not in force
    mk "$d" n1   # the first page's gate inside a block comment
    write_server_cpp "$d/n1" "$GOOD_GATE" $'        /*\n'"$GOOD_GATE"$'\n        */'
    mk "$d" n1b  # the second page's gate inside a block comment
    write_server_cpp "$d/n1b" $'        /*\n'"$GOOD_GATE"$'\n        */'
    mk "$d" n1c  # the same, with CRLF line ends
    write_server_cpp "$d/n1c" $'        /*\n'"$GOOD_GATE"$'\n        */'
    to_crlf "$d/n1c/src/rpc/server.cpp"
    mk "$d" n2   # under a disabled preprocessor block
    write_server_cpp "$d/n2" $'#if 0\n'"$GOOD_GATE"$'\n#endif'
    mk "$d" n2b  # under a build option
    write_server_cpp "$d/n2b" $'#ifndef DILITHION_REMOTE_MINER_UI\n'"$GOOD_GATE"$'\n#endif'
    mk "$d" n2c  # the gate starts under a build option that ends inside its refusal block
    write_server_cpp "$d/n2c" $'#if 0\n        const rpc::TokenPageGate gate = rpc::CheckTokenPageGate(\n            m_publicAPI, clientIP, m_hostValidatorReady, m_hostValidator, request);\n        if (gate != rpc::TokenPageGate::Allowed) {\n            return;\n#endif\n        }'
    mk "$d" n2d  # a build option opens inside the refusal block and ends after its closing brace
    write_server_cpp "$d/n2d" $'        const rpc::TokenPageGate gate = rpc::CheckTokenPageGate(\n            m_publicAPI, clientIP, m_hostValidatorReady, m_hostValidator, request);\n        if (gate != rpc::TokenPageGate::Allowed) {\n            return;\n#if 0\n        }\n#endif'
    mk "$d" n3   # under a run-time condition
    write_server_cpp "$d/n3" $'        if (!m_allowRemoteUi) {\n'"$(indent4 "$GOOD_GATE")"$'\n        }'
    mk "$d" n3b  # under a condition that is never true
    write_server_cpp "$d/n3b" $'        if (false) {\n'"$(indent4 "$GOOD_GATE")"$'\n        }'
    mk "$d" n3c  # the condition with its brace on its own line, so the block looks bare
    write_server_cpp "$d/n3c" $'        if (!m_allowRemoteUi)\n        {\n'"$(indent4 "$GOOD_GATE")"$'\n        }'
    mk "$d" n4   # both gates in the first page, none in the second
    write_server_cpp "$d/n4" '' "$GOOD_GATE"$'\n'"$GOOD_GATE"
    mk "$d" n5   # the second call moved into a later block of the same function
    write_server_cpp "$d/n5" "$GOOD_GATE"$'\n    }\n    if (page_three) {'
    # ---- the store call leaves its function but keeps its text
    mk "$d" n6   # the body moved into a helper that any path may call
    awk '{ print } /^std::string CRPCServer::MintPageToken\(\) \{$/ { print "    return NewToken();"; print "}"; print ""; print "std::string CRPCServer::NewToken() {" }' "$d/n6/src/rpc/server.cpp" > "$d/n6/src/rpc/server.cpp.new" && mv "$d/n6/src/rpc/server.cpp.new" "$d/n6/src/rpc/server.cpp"
    mk "$d" n6b  # the line moved into a lambda inside a new page
    add_file "$d/n6b" src/rpc/server.cpp '' 'void CRPCServer::ServeNewPage(int s)' '{' '    auto mk = [&]() {' '        return m_sessionTokens->Mint(tok_bytes, static_cast<int64_t>(time(nullptr)));' '    };' '}'
    # ---- a second way into the store's list
    mk "$d" n7   # a new store method that pushes into the list itself
    add_file "$d/n7" src/rpc/host_validator.cpp '' 'std::string SessionTokenStore::Issue(const std::string& token, int64_t nowUnix) {' '    m_tokens.push_back(Entry{token, nowUnix + m_ttl});' '    return token;' '}'
    mk "$d" n7b  # Mint delegating to a sibling that holds the body
    add_file "$d/n7b" src/rpc/host_validator.cpp '' 'std::string SessionTokenStore::MintWithTtl(const std::string& token, int64_t nowUnix) {' '    m_tokens.emplace_back(Entry{token, nowUnix + m_ttl});' '    return token;' '}'
    mk "$d" n8   # a pinned function that also writes the list
    add_file "$d/n8" src/rpc/host_validator.cpp '' 'size_t SessionTokenStore::Size() const {' '    m_tokens.emplace_back(Entry{"00", 0});' '    return m_tokens.size();' '}'
    mk "$d" n8b  # a write by assignment
    add_file "$d/n8b" src/rpc/host_validator.cpp '' 'size_t SessionTokenStore::Size() const {' '    m_tokens = other;' '    return 0;' '}'
    mk "$d" n8c  # a second push in Mint, different text from the pinned line
    add_file "$d/n8c" src/rpc/host_validator.cpp '' 'std::string SessionTokenStore::Mint(const std::vector<uint8_t>& randomBytes, int64_t nowUnix) {' '    m_tokens.push_back(Entry{"00", 0});' '}'
    mk "$d" n8d  # the local list that refills the token list gets an entry of its own
    add_file "$d/n8d" src/rpc/host_validator.cpp '' 'void SessionTokenStore::PruneExpired(int64_t nowUnix) {' '    live.push_back(Entry{"00", 0});' '}'
    mk "$d" n8e  # the list swapped with a list that is not the pruned one
    add_file "$d/n8e" src/rpc/host_validator.cpp '' 'size_t SessionTokenStore::Size() const {' '    m_tokens.swap(other);' '    return 0;' '}'
    mk "$d" n8f  # the list swapped with another list inside PruneExpired
    add_file "$d/n8f" src/rpc/host_validator.cpp '' 'void SessionTokenStore::PruneExpired(int64_t nowUnix) {' '    m_tokens.swap(other);' '}'
    mk "$d" n1d  # the gate's opening lines are in a comment, its return and brace are live
    write_server_cpp "$d/n1d" $'        /*\n        const rpc::TokenPageGate gate = rpc::CheckTokenPageGate(\n            m_publicAPI, clientIP, m_hostValidatorReady, m_hostValidator, request);\n        if (gate != rpc::TokenPageGate::Allowed) {\n        */\n            return;\n        }'
    mk "$d" n3d  # a lone brace two levels out from the gate, so the block is not bare
    write_server_cpp "$d/n3d" $'        int a = 0;\n    {\n'"$(indent4 "$GOOD_GATE")"$'\n        }'
    # ---- the guard's own parts
    mk "$d" n9  # a third page with its own complete gate: only the count catches it
    write_server_cpp "$d/n9" "$GOOD_GATE"$'\n        const std::string first = MintPageToken();\n    }\n    if (page_three) {\n'"$GOOD_GATE"
    mk "$d" n10  # the verdict compared with == instead of !=
    write_server_cpp "$d/n10" $'        const rpc::TokenPageGate gate = rpc::CheckTokenPageGate(\n            m_publicAPI, clientIP, m_hostValidatorReady, m_hostValidator, request);\n        if (gate == rpc::TokenPageGate::Allowed) {\n            return;\n        }'
    mk "$d" n11  # a complete gate in a function above HandleClient, none on the first page
    g=$'void CRPCServer::Elsewhere(int s) {\n'"$GOOD_GATE"$'\n}\n'
    write_server_cpp "$d/n11" "$GOOD_GATE" ''
    { printf '%s\n' "$g"; cat "$d/n11/src/rpc/server.cpp"; } > "$d/n11/src/rpc/server.cpp.new" && mv "$d/n11/src/rpc/server.cpp.new" "$d/n11/src/rpc/server.cpp"
    mk "$d" n12  # the helper's declaration text in another header
    add_file "$d/n12" src/rpc/other.h '    std::string MintPageToken();'
    mk "$d" s1   # the scan itself fails (run with a failing awk)
    # ---- every pinned site is counted: the tree with one of them missing
    mk "$d" c1;  drop_first "$d/c1/src/rpc/host_validator.h" 'std::string Mint('
    mk "$d" c2;  drop_first "$d/c2/src/rpc/host_validator.cpp" 'std::string SessionTokenStore::Mint('
    mk "$d" c3;  drop_first "$d/c3/src/rpc/server.cpp" 'return m_sessionTokens->Mint('
    mk "$d" c4;  drop_first "$d/c4/src/rpc/server.h" 'std::string MintPageToken();'
    mk "$d" c5;  drop_first "$d/c5/src/rpc/server.cpp" 'std::string CRPCServer::MintPageToken() {'
    mk "$d" c6;  drop_first "$d/c6/src/rpc/server.cpp" '        token = MintPageToken();'
    mk "$d" c7;  drop_first "$d/c7/src/rpc/server.cpp" 'return MintPageToken();'
    mk "$d" c8;  drop_first "$d/c8/src/rpc/server.h" 'MintSessionTokenForTest();'
    mk "$d" c9;  drop_first "$d/c9/src/rpc/server.cpp" 'std::string CRPCServer::MintSessionTokenForTest() {'
    mk "$d" c10; drop_first "$d/c10/src/rpc/host_validator.h" 'm_tokens;'
    mk "$d" c11; drop_first "$d/c11/src/rpc/host_validator.cpp" 'm_tokens.push_back(Entry{token'
    mk "$d" c12; drop_first "$d/c12/src/rpc/host_validator.cpp" 'm_tokens.swap(live);'
    mk "$d" c13; drop_first "$d/c13/src/rpc/host_validator.cpp" 'live.push_back(e);'
}

# make_positives DIR: the shapes that must pass.
make_positives() {
    local d="$1"
    mk "$d" p1   # the wallet page's shape: a bare block around the gate, a comment on its brace
    write_server_cpp "$d/p1" $'        {\n'"$(indent4 "$GOOD_GATE")"$'\n        }  // gate\n        // wallet-rpc-login-restore: mint a fresh token'
    mk "$d" p2   # the whole good tree with CRLF line ends
    to_crlf "$d/p2/src/rpc/server.cpp"; to_crlf "$d/p2/src/rpc/server.h"
    to_crlf "$d/p2/src/rpc/host_validator.h"; to_crlf "$d/p2/src/rpc/host_validator.cpp"
    mk "$d" p3   # names that only contain the word
    add_file "$d/p3" src/api/words.cpp 'int Mintage = 1; int reMint2 = 2; void MintPageTokenX();'
    mk "$d" p4   # the whole function inside a build option: the gates are under the same one
    { printf '#ifdef WITH_PAGES\n'; cat "$d/p4/src/rpc/server.cpp"; printf '#endif\n'; } > "$d/p4/src/rpc/server.cpp.new" && mv "$d/p4/src/rpc/server.cpp.new" "$d/p4/src/rpc/server.cpp"
    mk "$d" p5   # preprocessor lines at column 0 between the gate and the call
    write_server_cpp "$d/p5" "$GOOD_GATE"$'\n#ifdef VERBOSE\n        log_page();\n#endif'
    mk "$d" p6   # trailing blanks on every line of the page file
    awk '{ print $0 "  " }' "$d/p6/src/rpc/server.cpp" > "$d/p6/src/rpc/server.cpp.new" && mv "$d/p6/src/rpc/server.cpp.new" "$d/p6/src/rpc/server.cpp"
}

# make_zeros DIR: the shapes the guard does not catch; each must still return 0.
make_zeros() {
    local d="$1"
    mk "$d" z1    # a token a gated page keeps in a member and another page serves
    add_file "$d/z1" src/rpc/pages_extra.cpp 'void CRPCServer::ServeCached(int s)' '{' '    send_page(m_cachedToken);' '}'
    mk "$d" z2    # a callable created behind a gate and called by another page
    P2CALL=$'        m_mkTok = [this]() { return MintPageToken(); };' write_server_cpp "$d/z2" "$GOOD_GATE"
    add_file "$d/z2" src/rpc/pages_extra.cpp 'void CRPCServer::ServeLater(int s)' '{' '    const std::string t = m_mkTok();' '}'
    mk "$d" z3    # the configured credential itself written into a page
    add_file "$d/z3" src/rpc/pages_extra.cpp 'void CRPCServer::ServeCredential(int s)' '{' '    send_page(m_sessionAuthPass);' '}'
    mk "$d" z4    # a new token class with its own store
    add_file "$d/z4" src/rpc/other_tokens.cpp 'std::string OtherTokenStore::Issue() {' '    m_list.push_back(RandomHex());' '    return m_list.back();' '}'
    mk "$d" z5    # the body of the gate function loses its checks
    add_file "$d/z5" src/rpc/gate.cpp 'rpc::TokenPageGate rpc::CheckTokenPageGate(bool publicAPI, const std::string& ip) {' '    return rpc::TokenPageGate::Allowed;' '}'
    mk "$d" z6    # a variable of the same name as a gate argument, declared just before the gate
    write_server_cpp "$d/z6" $'        const std::string clientIP = "127.0.0.1";\n'"$GOOD_GATE"
    mk "$d" z7a   # a return under an unbraced condition, written at the block's own indent
    write_server_cpp "$d/z7a" $'        const rpc::TokenPageGate gate = rpc::CheckTokenPageGate(\n            m_publicAPI, clientIP, m_hostValidatorReady, m_hostValidator, request);\n        if (gate != rpc::TokenPageGate::Allowed) {\n            send_response_and_cleanup(refusal);\n            if (never)\n            return;\n        }'
    mk "$d" z7b   # a one-line conditional goto ahead of the return
    write_server_cpp "$d/z7b" $'        const rpc::TokenPageGate gate = rpc::CheckTokenPageGate(\n            m_publicAPI, clientIP, m_hostValidatorReady, m_hostValidator, request);\n        if (gate != rpc::TokenPageGate::Allowed) {\n            if (skip) goto done;\n            return;\n        }'
    mk "$d" z8a   # a name made by token pasting
    add_file "$d/z8a" src/rpc/pages_extra.cpp '#define MKTOK(a, b) a##b' 'void CRPCServer::ServePasted(int s)' '{' '    const std::string t = MKTOK(MintPage, Token)();' '}'
    mk "$d" z8b   # a macro put in place of the gated call, used by another page
    P2CALL='#define GETTOK() MintPageToken()' write_server_cpp "$d/z8b" "$GOOD_GATE"
    add_file "$d/z8b" src/rpc/pages_extra.cpp 'void CRPCServer::ServeMacro(int s)' '{' '    const std::string t = GETTOK();' '}'
    mk "$d" z9a   # a backslash-newline inside the name
    add_file "$d/z9a" src/rpc/pages_extra.cpp 'void CRPCServer::ServeSplit(int s)' '{' '    const std::string t = MintPage\' 'Token();' '}'
    mk "$d" z9b   # a raw-string line that starts with /*, hiding the code after it
    add_file "$d/z9b" src/rpc/pages_extra.cpp 'void CRPCServer::ServeRaw(int s)' '{' '    const char* s = R"(' '/* raw text' ')";' '    const std::string t = m_x->Mint(b, 0);' '}'
    mk "$d" z9c   # a // comment ending in a backslash, then a line that starts with /*
    add_file "$d/z9c" src/rpc/pages_extra.cpp 'void CRPCServer::ServeNote(int s)' '{' '    // a note \' '/* still the note' '    const std::string t = m_x->Mint(b, 0);' '}'
    mk "$d" z9d   # a block comment that opens after code, with the gate inside it
    write_server_cpp "$d/z9d" $'        int unused = 0; /*\n'"$GOOD_GATE"$'\n        */'
    mk "$d" z10a  # a call under src/test/
    add_file "$d/z10a" src/test/more_tests.cpp 'void T() { h->Mint(b, 1); MintPageToken(); }'
    mk "$d" z10b  # a call outside src/
    add_file "$d/z10b" tools/helper.cpp 'void T() { h->Mint(b, 1); MintPageToken(); }'
    mk "$d" z11   # a symbolic link to a file outside src/ (links are not followed); skipped where ln -s copies
    add_file "$d/z11" tools/linked.cpp 'void T() { h->Mint(b, 1); }'
    ln -s "$d/z11/tools/linked.cpp" "$d/z11/src/rpc/linked.cpp" 2>/dev/null
    mk "$d" z12   # a file in UTF-16
    printf 'x\000-\000>\000M\000i\000n\000t\000(\0001\000)\000;\000\n\000' > "$d/z12/src/rpc/wide.cpp"
    mk "$d" z13   # an alias of the token list inside a pinned store function
    add_file "$d/z13" src/rpc/host_validator.cpp '' 'size_t SessionTokenStore::Size() const {' '    auto& v = m_tokens;' '    v.push_back(Entry{"00", 0});' '    return v.size();' '}'
    mk "$d" z14   # a gate nested in a condition, but indented as if it were not
    write_server_cpp "$d/z14" $'        if (!m_allowRemoteUi) {\n'"$GOOD_GATE"$'\n        }'
    mk "$d" z15   # a gate argument reassigned just before the gate: not seen by the census (the const declarations make it fail to compile)
    write_server_cpp "$d/z15" $'        clientIP = "127.0.0.1";\n'"$GOOD_GATE"
}

# run_check TREE NAME: check_tree, with the one fixture that needs a failing awk.
run_check() {
    if [ "$2" = "s1" ]; then CENSUS_AWK_BIN=false check_tree "$1"; else check_tree "$1"; fi
}

# A failing run must say where (file:line or the whole tree), which rule, and the remedy.
output_shape_ok() {
    printf '%s\n' "$1" | grep -q '^  remedy (rule [0-9])' || return 1
    ! printf '%s\n' "$1" | grep -q "$(printf '\r')" || return 1   # a CRLF source line is quoted without its CR
    ! printf '%s\n' "$1" | grep '^  FAIL ' | grep -qv '^  FAIL \(([a-z ]*)\|[^ ][^ ]*:[0-9][0-9]*\) rule [0-9]: '
}

self_test() {
    local d name want out nneg=0 npass=0 npos=0 nzero=0 nzskip=0 item rc njob
    d=$(mktemp -d "${TMPDIR:-/tmp}/mintcensus.XXXXXX") || return 1
    make_good_tree "$d/good"
    if ! check_tree "$d/good" >/dev/null 2>&1; then
        echo "self-test: the good fixture failed"
        check_tree "$d/good"
        rm -rf "$d"; return 1
    fi
    echo "self-test: good fixture passes"
    make_negatives "$d"; make_positives "$d"; make_zeros "$d"
    # Run every tree's check, eight at a time (process starts dominate the cost
    # on Windows); each leaves NAME.out and NAME.rc, read below in list order.
    njob=0
    for item in $(printf '%s\n' "$NEG_FIXTURES" | while IFS=: read -r name want; do printf '%s ' "$name"; done) $POS_FIXTURES $ZERO_FIXTURES; do
        ( run_check "$d/$item" "$item" > "$d/$item.out" 2>&1; echo $? > "$d/$item.rc" ) &
        njob=$((njob + 1))
        if [ $((njob % 8)) -eq 0 ]; then wait; fi
    done
    wait
    while IFS= read -r item; do
        [ -n "$item" ] || continue
        name=${item%%:*}
        want=${item#*:}
        nneg=$((nneg + 1))
        out=$(cat "$d/$name.out"); rc=$(cat "$d/$name.rc")
        if [ "$rc" = "0" ]; then
            echo "self-test: negative fixture '$name' did not fail the guard"
            rm -rf "$d"; return 1
        fi
        if ! printf '%s\n' "$out" | grep -q -- "$want"; then
            echo "self-test: negative fixture '$name' failed, but not for its own reason ('$want'):"
            printf '%s\n' "$out"
            rm -rf "$d"; return 1
        fi
        if ! output_shape_ok "$out"; then
            echo "self-test: negative fixture '$name' failed without saying where, which rule and the remedy:"
            printf '%s\n' "$out"
            rm -rf "$d"; return 1
        fi
        npass=$((npass + 1))
    done <<EOF
$NEG_FIXTURES
EOF
    for name in $POS_FIXTURES; do
        npos=$((npos + 1))
        out=$(cat "$d/$name.out"); rc=$(cat "$d/$name.rc")
        if [ "$rc" != "0" ]; then
            echo "self-test: positive fixture '$name' failed the guard:"
            printf '%s\n' "$out"
            rm -rf "$d"; return 1
        fi
    done
    for name in $ZERO_FIXTURES; do
        if [ "$name" = "z11" ] && [ ! -L "$d/z11/src/rpc/linked.cpp" ]; then
            nzskip=$((nzskip + 1)); continue   # ln -s made a copy here, so there is no link to test
        fi
        nzero=$((nzero + 1))
        out=$(cat "$d/$name.out"); rc=$(cat "$d/$name.rc")
        if [ "$rc" != "0" ]; then
            echo "self-test: NOT-covered fixture '$name' now fails the guard: move its line in the header from"
            echo "  \"NOT covered: returns 0\" to \"Fails the guard\", and move the fixture to the negative list:"
            printf '%s\n' "$out"
            rm -rf "$d"; return 1
        fi
    done
    echo "self-test: $npass of $nneg negative fixtures fail the guard for their own reason; $npos positive fixtures plus the good fixture pass; $nzero NOT-covered fixtures return 0 ($nzskip skipped on this host)"
    rm -rf "$d"
    return 0
}

if [ "${1:-}" = "--make-fixtures" ]; then
    [ -n "${2:-}" ] || { echo "usage: --make-fixtures DIR"; exit 2; }
    mkdir -p "$2" || exit 2
    make_good_tree "$2/good"
    make_negatives "$2"; make_positives "$2"; make_zeros "$2"
    echo "fixtures written under $2"
    exit 0
fi

if [ "${1:-}" = "--self-test" ]; then
    self_test || exit 2
fi

if check_tree "."; then
    echo "check_token_mint_census: OK (the pinned Mint sites, the MintPageToken calls behind gates in force, the seam sites, the store's token list)"
    exit 0
fi
exit 1
