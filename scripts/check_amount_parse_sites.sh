#!/usr/bin/env bash
# ==============================================================================
# check_amount_parse_sites.sh -- RPC, x402 and API handlers read an amount in one
# way only: RPCUtil::AmountFromJson (coins) or RPCUtil::IonsFromJson (ions).
# ==============================================================================
#
# WHY. An amount read as a double and multiplied (d * 100000000), or scanned out of
# the request text with a library call that stops at the first odd character
# (std::stoll stops at "." and at "e"), pays a different amount from the one the
# caller wrote: 0.29 pays 28,999,999 ions, 0.00005 pays 5 coins. One exact parser
# (src/util/moneystr.cpp, src/rpc/json_util.h) is the only reader this guard allows.
#
# SCOPE. Every *.cpp and *.h under src/rpc/ and src/x402/ at any depth, and src/api/*.cpp (not the generated
# src/api/*.h), plus Makefile and the flags files under depends/ for rule 4.
#
# THE RULE (each violation prints file:line: <why>: <line>; exit status 1)
#   1. Forbidden on any line: "* 100000000" and "100000000 *" (with or without
#      spaces), "* COIN", "* 1e8", SafeParseDouble, get<double>(), get<float>, get<long double>,
#      get_to(, std::stoll, std::stoull, std::stod, unqualified strtod( stof( sscanf(,
#      std::strtod, atof(.
#      Also forbidden: strtoll( strtol( stol( stoi( atoll( atoi( (qualified or not);
#      "COIN *" and "1e8 *" with the factor on the left; "* 1E8" and "* 1e+8" and their
#      left-hand forms; and an integer get<int64_t>() / get<uint64_t>() / get<long long>() /
#      get<long>() / get<int>() on a line that names an amount, max_fee or ions value.
#   2. Field reads: a line that reads a field named "amount", "send_amount",
#      "receive_amount" or "max_fee" in one of the forms ["<f>"], .at("<f>"),
#      .value("<f>", find("\"<f>\""), or ExtractInt(..., "<f>"...) must also carry
#      AmountFromJson( or IonsFromJson( on the same line, as a whole token in the code part of the
#      line (a // comment, or a longer name that ends in AmountFromJson(, does not count).
#   3. Allow-list: a line that carries the comment
#          // amount-guard: not-an-amount: <reason>
#      with a non-empty reason passes. The guard prints every such line with its
#      reason. A marker with an empty reason is itself a violation.
#   4. Build flags: -ffast-math, -Ofast and -funsafe-math in Makefile or in the
#      depends/ flags files fail (a line whose first character is # is a comment
#      and is skipped).
#
# Until the commit that moves the last reader to the exact parser lands, this guard
# is red by design; the failure message says so.
#
# Usage:
#   scripts/check_amount_parse_sites.sh --self-test   plants lines it must reject, and a marker it must accept
#   scripts/check_amount_parse_sites.sh               the live tree (or $AMOUNT_GUARD_ROOT)

set -u
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="${AMOUNT_GUARD_ROOT:-$(cd "$SCRIPT_DIR/.." && pwd)}"

if ! command -v awk >/dev/null 2>&1; then
    echo "===== amount parse-site guard: FAIL (no awk on PATH) ====="
    exit 2
fi

# scan_sources <root>: prints "V file:line: why: text" and "A file:line: reason" lines.
scan_sources() {
    local root="$1" f
    local files
    files="$( { find "$root/src/rpc" "$root/src/x402" -type f \( -name '*.cpp' -o -name '*.h' \) 2>/dev/null; ls "$root"/src/api/*.cpp 2>/dev/null; } | LC_ALL=C sort)"
    while IFS= read -r f; do
        [ -f "$f" ] || continue
        awk -v file="${f#"$root"/}" '
        function trim(s) { gsub(/^[ \t\r]+/, "", s); gsub(/[ \t\r]+$/, "", s); return s }
        function has(s, t) { return index(s, t) > 0 }
        BEGIN {
            nf = split("amount send_amount receive_amount max_fee", F, " ")
            nw = split("SafeParseDouble|get<double>()|get<float>|get<long double>|get_to(|std::stoll|std::stoull|std::stod|std::strtod|atof(", W, "|")
        }
        {
            line = $0
            why = ""
            # the code part of the line: a // comment does not count as a call
            code = line
            cp = index(code, "//")
            if (cp > 0) code = substr(code, 1, cp - 1)
            okcall = (code ~ /(^|[^A-Za-z0-9_])AmountFromJson[[:space:]]*[(]/) || (code ~ /(^|[^A-Za-z0-9_])IonsFromJson[[:space:]]*[(]/)
            # rule 1: multiply by 1e8 (the digit before / after must not be part of a longer number)
            if (line ~ /\*[ \t]*100000000([^0-9]|$)/ || line ~ /(^|[^0-9])100000000[ \t]*\*/) why = "amount multiplied by 100000000"
            if (why == "" && line ~ /\*[ \t]*COIN([^A-Za-z0-9_]|$)/) why = "amount multiplied by COIN"
            if (why == "" && line ~ /\*[ \t]*1e8([^0-9]|$)/) why = "amount multiplied by 1e8"
            if (why == "" && line ~ /(^|[^A-Za-z0-9_])COIN[ \t]*\*/) why = "amount multiplied by COIN"
            if (why == "" && (line ~ /\*[ \t]*1[eE]\+?8([^0-9]|$)/ || line ~ /(^|[^0-9.eE])1[eE]\+?8[ \t]*\*/)) why = "amount multiplied by 1e8"
            if (why == "" && line ~ /(^|[^A-Za-z0-9_])(std::|::)?strtoll[ \t]*\(/) why = "forbidden strtoll("
            if (why == "" && line ~ /(^|[^A-Za-z0-9_])(std::|::)?strtol[ \t]*\(/) why = "forbidden strtol("
            if (why == "" && line ~ /(^|[^A-Za-z0-9_])(std::|::)?stol[ \t]*\(/) why = "forbidden stol("
            if (why == "" && line ~ /(^|[^A-Za-z0-9_])(std::|::)?stoi[ \t]*\(/) why = "forbidden stoi("
            if (why == "" && line ~ /(^|[^A-Za-z0-9_])(std::|::)?atoll[ \t]*\(/) why = "forbidden atoll("
            if (why == "" && line ~ /(^|[^A-Za-z0-9_])(std::|::)?atoi[ \t]*\(/) why = "forbidden atoi("
            if (why == "" && line ~ /\.get[ \t]*<[ \t]*(std::)?(int64_t|uint64_t|long long|unsigned long long|long|int)[ \t]*>[ \t]*\(/ && tolower(line) ~ /(amount|max_fee|ions)/) why = "integer get<> on an amount value"
            if (why == "" && line ~ /(^|[^:A-Za-z0-9_])strtod[ \t]*\(/) why = "forbidden strtod("
            if (why == "" && line ~ /(^|[^:A-Za-z0-9_])stof[ \t]*\(/) why = "forbidden stof("
            if (why == "" && line ~ /(^|[^:A-Za-z0-9_])sscanf[ \t]*\(/) why = "forbidden sscanf("
            for (i = 1; i <= nw && why == ""; i++) if (has(line, W[i])) why = "forbidden " W[i]
            # rule 2: field reads
            if (why == "") {
                for (i = 1; i <= nf && why == ""; i++) {
                    f = F[i]
                    rd = has(line, "[\"" f "\"]") || has(line, ".at(\"" f "\")") || has(line, ".value(\"" f "\"") \
                      || has(line, "find(\"\\\"" f "\\\"\")") || (has(line, "ExtractInt(") && has(line, "\"" f "\""))
                    if (rd && !okcall) why = "field \"" f "\" read without AmountFromJson/IonsFromJson"
                }
            }
            # rule 3: allow-list marker
            mk = index(line, "// amount-guard: not-an-amount:")
            if (mk > 0) {
                reason = trim(substr(line, mk + length("// amount-guard: not-an-amount:")))
                if (reason == "") { printf "V %s:%d: allow-list marker without a reason: %s\n", file, NR, trim(line); next }
                printf "A %s:%d: %s\n", file, NR, reason
                next
            }
            if (why != "") printf "V %s:%d: %s: %s\n", file, NR, why, trim(line)
        }' "$f" || printf 'V %s:0: guard internal error (awk failed on this file)\n' "${f#"$root"/}"
    done <<< "$files"
}

# scan_flags <root>: rule 4.
scan_flags() {
    local root="$1" f
    for f in "$root"/Makefile $(find "$root/depends" -maxdepth 3 \( -name '*.mk' -o -name 'Makefile' -o -name '*.sh' \) 2>/dev/null); do
        [ -f "$f" ] || continue
        awk -v file="${f#"$root"/}" '
        /^[ \t]*#/ { next }
        /-ffast-math|-Ofast|-funsafe-math/ { printf "V %s:%d: forbidden build flag: %s\n", file, NR, $0 }
        ' "$f" || printf 'V %s:0: guard internal error (awk failed on this file)\n' "${f#"$root"/}"
    done
}

# run_guard <root>: sets NV (violations) and prints the report.
run_guard() {
    local root="$1" out
    out="$( { scan_sources "$root"; scan_flags "$root"; } )"
    NV=$(printf '%s\n' "$out" | grep -c '^V ' || true)
    local na
    na=$(printf '%s\n' "$out" | grep -c '^A ' || true)
    printf '%s\n' "$out" | grep '^A ' | sed 's/^A /allow-list: /'
    printf '%s\n' "$out" | grep '^V ' | sed 's/^V /VIOLATION: /'
    NA=$na
}

if [ "${1:-}" = "--self-test" ]; then
    mkdir -p "$ROOT/build"
    work="$(mktemp -d "$ROOT/build/amount_guard_selftest.XXXXXX")"
    trap 'rm -rf "$work"' EXIT
    mkdir -p "$work/src/rpc" "$work/src/x402" "$work/src/api" "$work/depends/x"
    printf 'CXXFLAGS = -O2\n' > "$work/Makefile"
    cat > "$work/src/rpc/ok.cpp" <<'EOF'
CAmount a = RPCUtil::AmountFromJson(obj["amount"], "amount");
auto b = RPCUtil::IonsFromJson(obj.at("amount"), "amount");
auto c = RPCUtil::AmountFromJson(obj.at("amount"), "amount"); // checked
double r = d / 100000000.0;
double mf = mfr.get<double>(); // amount-guard: not-an-amount: a fee rate, not an amount
EOF
    run_guard "$work" >/dev/null
    if [ "$NV" -ne 0 ] || [ "$NA" -ne 1 ]; then
        echo "amount guard self-test: FAIL (clean fixture: $NV violations, $NA allow-list lines; want 0 and 1)"; exit 1
    fi

    # expect_reject <name> <expected-term> <line>: the line must be rejected, and the violation
    # text must name <expected-term> (so each planted line pins exactly one term).
    expect_reject() {
        printf '%s\n' "$3" > "$work/src/rpc/bad.cpp"
        local rep
        run_guard "$work" > "$work/rep.txt"; rep="$(cat "$work/rep.txt")"
        if [ "$NV" -lt 1 ]; then echo "amount guard self-test: FAIL (planted line not rejected: $1)"; exit 1; fi
        if ! printf '%s\n' "$rep" | grep -F -q -- "$2"; then
            echo "amount guard self-test: FAIL (planted line for '$1' was rejected for another reason, wanted '$2'): $rep"; exit 1
        fi
    }
    expect_reject "100000000 on the right" "amount multiplied by 100000000" 'CAmount x = v * 100000000;'
    expect_reject "100000000 on the left" "amount multiplied by 100000000" 'CAmount x = 100000000 * v;'
    expect_reject "* COIN" "amount multiplied by COIN" 'CAmount x = fee * COIN;'
    expect_reject "* 1e8" "amount multiplied by 1e8" 'auto x = fee * 1e8;'
    expect_reject "get<double>()" "forbidden get<double>()" 'double q = v.get<double>();'
    expect_reject "get<float>" "forbidden get<float>" 'float q = v.get<float>();'
    expect_reject "get<long double>" "forbidden get<long double>" 'auto q = v.get<long double>();'
    expect_reject "get_to(" "forbidden get_to(" 'v.get_to(q);'
    expect_reject "std::stoll" "forbidden std::stoll" 'int64_t n = std::stoll(s);'
    expect_reject "std::stoull" "forbidden std::stoull" 'uint64_t n = std::stoull(s);'
    expect_reject "std::stod" "forbidden std::stod" 'double d = std::stod(s);'
    expect_reject "std::strtod" "forbidden std::strtod" 'double d = std::strtod(s, nullptr);'
    expect_reject "atof(" "forbidden atof(" 'double d = atof(s);'
    expect_reject "strtod(" "forbidden strtod(" 'double d = strtod(s, nullptr);'
    expect_reject "stof(" "forbidden stof(" 'float d = stof(s);'
    expect_reject "sscanf(" "forbidden sscanf(" 'sscanf(s, "%lf", &d);'
    expect_reject "SafeParseDouble" "forbidden SafeParseDouble" 'SafeParseDouble(s, 0, 1);'
    expect_reject "strtoll(" "forbidden strtoll(" 'int64_t n = strtoll(s, nullptr, 10);'
    expect_reject "strtol(" "forbidden strtol(" 'long n = strtol(s, nullptr, 10);'
    expect_reject "std::stol" "forbidden stol(" 'long n = std::stol(s);'
    expect_reject "std::stoi" "forbidden stoi(" 'int n = std::stoi(s);'
    expect_reject "atoll(" "forbidden atoll(" 'long long n = atoll(s);'
    expect_reject "atoi(" "forbidden atoi(" 'int n = atoi(s);'
    expect_reject "COIN * on the left" "amount multiplied by COIN" 'CAmount x = COIN * v;'
    expect_reject "* 1E8" "amount multiplied by 1e8" 'auto x = fee * 1E8;'
    expect_reject "* 1e+8" "amount multiplied by 1e8" 'auto x = fee * 1e+8;'
    expect_reject "1e8 * on the left" "amount multiplied by 1e8" 'auto x = 1e8 * fee;'
    expect_reject "get<int64_t>() on an amount" "integer get<> on an amount value" 'int64_t amount_v = v.get<int64_t>();'
    expect_reject "get<long long>() on an amount" "integer get<> on an amount value" 'long long amount_v = v.get<long long>();'
    expect_reject "a read cleared only by an end-of-line comment" 'field "amount" read without' 'auto a = j.at("amount"); // AmountFromJson('
    expect_reject "a longer name ending in AmountFromJson(" 'field "amount" read without' 'auto a = NotAmountFromJson(j.at("amount"));'
    expect_reject "[\"max_fee\"] read" 'field "max_fee" read without' 'auto f = params["max_fee"];'
    expect_reject ".at(\"amount\") read" 'field "amount" read without' 'auto a = j.at("amount");'
    expect_reject ".value(\"amount\") read" 'field "amount" read without' 'auto a = j.value("amount", 0);'
    expect_reject "find of the request text" 'field "amount" read without' 'size_t p = params.find("\"amount\"");'
    expect_reject "ExtractInt on amount" 'field "amount" read without' 'ExtractInt(body, "amount", amount);'
    expect_reject "marker with an empty reason" "allow-list marker without a reason" 'double q = p.get<double>(); // amount-guard: not-an-amount:   '
    rm -f "$work/src/rpc/bad.cpp"

    # files at any depth under src/rpc and src/x402 are scanned
    mkdir -p "$work/src/rpc/a/b" "$work/src/x402/c/d"
    printf 'double d = v.get<double>();\n' > "$work/src/rpc/a/b/deep.cpp"
    run_guard "$work" >/dev/null
    if [ "$NV" -lt 1 ]; then echo "amount guard self-test: FAIL (a file two levels under src/rpc was not scanned)"; exit 1; fi
    rm -f "$work/src/rpc/a/b/deep.cpp"
    printf 'double d = v.get<double>();\n' > "$work/src/x402/c/d/deep.h"
    run_guard "$work" >/dev/null
    if [ "$NV" -lt 1 ]; then echo "amount guard self-test: FAIL (a file two levels under src/x402 was not scanned)"; exit 1; fi
    rm -f "$work/src/x402/c/d/deep.h"

    # headers under src/rpc and src/x402 are scanned; the generated src/api/*.h are not
    printf 'double d = v.get<double>();\n' > "$work/src/rpc/bad.h"
    run_guard "$work" >/dev/null
    if [ "$NV" -lt 1 ]; then echo "amount guard self-test: FAIL (a header under src/rpc was not scanned)"; exit 1; fi
    rm -f "$work/src/rpc/bad.h"
    printf 'double d = v.get<double>();\n' > "$work/src/x402/bad.h"
    run_guard "$work" >/dev/null
    if [ "$NV" -lt 1 ]; then echo "amount guard self-test: FAIL (a header under src/x402 was not scanned)"; exit 1; fi
    rm -f "$work/src/x402/bad.h"
    printf 'double d = v.get<double>();\n' > "$work/src/api/gen.h"
    run_guard "$work" >/dev/null
    if [ "$NV" -ne 0 ]; then echo "amount guard self-test: FAIL (a generated src/api header was scanned)"; exit 1; fi
    rm -f "$work/src/api/gen.h"

    # an awk that fails on one file must surface as a violation, never as a silent pass
    real_awk="$(command -v awk)"
    mkdir -p "$work/shim"
    cat > "$work/shim/awk" <<SHIMEOF
#!/usr/bin/env bash
for a in "\$@"; do case "\$a" in *awkfail*) exit 2;; esac; done
exec "$real_awk" "\$@"
SHIMEOF
    chmod +x "$work/shim/awk"
    printf 'int x = 1;
' > "$work/src/rpc/awkfail.cpp"
    saved_path="$PATH"
    PATH="$work/shim:$PATH"
    run_guard "$work" > "$work/rep.txt"
    PATH="$saved_path"
    if [ "$NV" -lt 1 ] || ! grep -F -q "guard internal error" "$work/rep.txt"; then
        echo "amount guard self-test: FAIL (an awk failure on a source file was not reported as an internal-error violation)"; exit 1
    fi
    rm -f "$work/src/rpc/awkfail.cpp"
    printf 'CXXFLAGS = -O2
' > "$work/depends/x/awkfail.mk"
    PATH="$work/shim:$PATH"
    run_guard "$work" > "$work/rep.txt"
    PATH="$saved_path"
    if [ "$NV" -lt 1 ] || ! grep -F -q "guard internal error" "$work/rep.txt"; then
        echo "amount guard self-test: FAIL (an awk failure on a flags file was not reported as an internal-error violation)"; exit 1
    fi
    rm -f "$work/depends/x/awkfail.mk"
    run_guard "$work" >/dev/null
    if [ "$NV" -ne 0 ]; then echo "amount guard self-test: FAIL (the clean tree is not clean after the awk-failure cases)"; exit 1; fi

    expect_flag() {  # expect_flag <flag>
        printf 'CXXFLAGS = -O2 %s\n' "$1" > "$work/Makefile"
        run_guard "$work" >/dev/null
        if [ "$NV" -lt 1 ]; then echo "amount guard self-test: FAIL (build flag not rejected: $1)"; exit 1; fi
    }
    expect_flag "-ffast-math"
    expect_flag "-Ofast"
    expect_flag "-funsafe-math-optimizations"
    printf '# never use -ffast-math here\nCXXFLAGS = -O2\n' > "$work/Makefile"
    run_guard "$work" >/dev/null
    if [ "$NV" -ne 0 ]; then echo "amount guard self-test: FAIL (a comment about -ffast-math was rejected)"; exit 1; fi

    echo "amount guard self-test: OK (clean fixture passes; 37 planted lines, one per term, are each rejected for their own term; files at any depth under src/rpc and src/x402 are scanned and src/api/*.h is not; 3 build flags are rejected; an awk failure on a source file and on a flags file is reported as an internal-error violation; a marker with a reason is accepted, one without is rejected)"
    exit 0
fi
run_guard "$ROOT"
if [ "$NV" -gt 0 ]; then
    echo "===== amount parse-site guard: FAIL ($NV lines) ====="
    echo "Each line above reads an amount outside RPCUtil::AmountFromJson / IonsFromJson, or is a build flag"
    echo "that breaks exact arithmetic. Fix the line, or, if it is not an amount, add"
    echo "    // amount-guard: not-an-amount: <reason>"
    echo "NOTE: this guard is red from commit A1-5 until commit A1-6 (the fix that moves the last readers"
    echo "to the exact parser) lands, by design."
    exit 1
fi
echo "===== amount parse-site guard: PASS ($NA allow-listed lines) ====="
exit 0
