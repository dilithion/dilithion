#!/usr/bin/env bash
# ==============================================================================
# check_no_fortest_calls.sh - no `...ForTest(` call outside the test sources.
# ==============================================================================
# ADVISORY TOOL, NOT A CI GATE. This script is not run by .github/workflows/ci.yml and no build or release step
# depends on it. A text scanner cannot parse C++, and the guard drew a different class of finding in each review
# round, so a clean run is information, not a proof. Measured gaps (review round 4, against the 145a469e script):
#   * calls it does NOT report (7): obj.ResetForTest<decltype(x)>(); obj.ResetForTest<sizeof(int)>();
#     T::template ResetForTest(); (ZapForTest)(); a call on the same line after a digit-separated literal such as
#     `int n = 0xA'B'C;` (the stripper treats the quote as opening a character literal and eats the rest of the
#     line); a member name split by a backslash-newline (obj.ResetForTest\ + newline + ();); `compl ZapForTest();`.
#     The differential shares the template-argument blind spot (both patterns use `<[^;(){}]*>`).
#   * declarations it WRONGLY flags (5): extern "C" void HookForTest(); typedef void HookForTest();
#     void Ordinary(), ResetForTest(); template<class T> std::remove_reference_t<T&&> ResetForTest();
#     CFooForTest::CFooForTest() {}
#   * two stripper cases that hide a following call: a hex digit separator (`0xDEAD'BEEF'CAFE`, read as a
#     character-literal start after the hex digits), and an unclosed `"` inside code the compiler skips (prose under
#     `#if 0`, or the text of a `#error` line), which blanks everything up to the next `"` in the file, across lines.
# The live tree was clean by this script and by an independent regex when the gaps were measured. Treat a hit as a
# lead to read and a clean run as no evidence on its own. The intended replacement is a compiler-enforced check
# (for example an attribute on test-seam declarations that is an error in non-test translation units).
#
# A seam named `...ForTest` / `...ForTests` (SetXForTest, FreezeClockForTest, ResetXForTests, ...) exists so a test
# can reach state production never touches. A production source file that CALLS one has made the test seam part of
# the node: it would then run in a shipped binary (the DILITHION_TEST_HOOKS machinery only removes the DEFINITIONS
# in some builds, which is a link error at best and a silent behaviour change at worst). This guard fails on any
# direct CALL of a function whose name ends `ForTest` or `ForTests` in a .cpp/.h/.hpp/.cc file of src/:
#
#   * member calls:     obj.NameForTest(   ptr->NameForTest(   also across a line break, and with explicit
#                       template arguments (obj.NameForTest<int>( ). A member access (`.` / `->` before the name)
#                       is ALWAYS a call: the declaration heuristic below is never consulted for it.
#   * qualified calls:  Type::NameForTest(   Type::NameForTest<T>(
#   * bare calls:       NameForTest(   NameForTest<T>(   (inside a member function of the same class, or after a
#                       `using`), unless the name is a declaration.
#
# How it decides (a text scanner, three layers):
#   1. comments and string / character / raw-string literals are removed first (line numbers hold; prefixes
#      L u U u8 on a character literal, R u8R uR UR LR on a raw string, and the digit separator 1'000 are handled);
#   2. every `...ForTest(` name is a CALL unless it is a DECLARATION or DEFINITION. A bare or qualified name is a
#      declaration only when its run of type words starts at a statement or declaration boundary (file start,
#      `;`, `{`, `}`, an access specifier's `:`, the `>` closing `template<...>`, a preprocessor line) and holds
#      only type tokens (words, `*` `&` `&&`, template-ids, `decltype(...)`, attributes); `=`, `(`, `,`, `?`, `||`,
#      an operator or a keyword such as `return` before the name makes it a call. `unsigned` / `long` / `auto` /
#      `decltype(...)` alone are types; `T&& Name(` and `auto Name() -> T` are declarations. Unevaluated operands
#      (sizeof( decltype( noexcept( alignof( ) stay REPORTED (conservative). A bare name at the start of a
#      statement after a type-looking word (`a && Name();`) reads as a declaration, which a text scanner cannot
#      tell apart;
#   3. a built-in differential: every match of the plain member-call pattern
#      `(\.|->)\s*[A-Za-z0-9_]*ForTests?\s*(<...>)?\s*\(` in the stripped code must be a call the scanner reported or
#      allowlisted; if not, the scan fails with "scanner disagreement", so the scanner can never see fewer member
#      calls than the regex.
#
# WHAT A TEXT SCANNER CANNOT SEE: this is a tripwire for DIRECT calls, not a proof. It does not see a call made
# through a function pointer, std::function, std::bind / std::invoke / std::mem_fn or a pointer to member
# (`(obj.*pmf)()`); a macro that hides the name or the open parenthesis; token pasting (`n##ForTest`); a
# universal-character-name spelling of the name; a line splice (backslash-newline) inside the name; code in
# files whose extension is not .cpp / .h / .hpp / .cc; or a name that does not end ForTest / ForTests. Code under
# `#if 0` is still scanned, but an unclosed `"` in such code can blank a later call (see the gaps above). `ForTesting` is not covered.
#
# Exempt: files under src/test/ ONLY. A standalone test executable that lives elsewhere in src/ is not exempt by
# its name (`*_test.cpp` is no longer special): its calls must be allowlisted or moved to src/test/ (the one such
# file with calls, src/vdf/vdf_lottery_test.cpp, is allowlisted below with its call count).
#
# The ALLOWLIST is closed. An entry is: file | exact call text | EXACT occurrences | reason. "Exact call text" is
# the whitespace-free text from the start of the receiver to the open parenthesis (`m_clock->FreezeForTest(`),
# compared for EQUALITY with the call found in code (comments and strings are already removed, so a comment cannot
# satisfy it). The count is exact in both directions: a second copy of an allowlisted call exceeds it and fails, and
# fewer calls than the count ("allowlist entry stale") also fails, so a removed call cannot leave a slot for a new
# one. Note the allowlist keys on file and text, not on the enclosing function: a call moved within its file is not
# detected.
#
#   scripts/check_no_fortest_calls.sh --self-test   one doctored fixture per shape, the allowlist arms, the
#                                                    differential against a doctored scanner, a clean tree
#   scripts/check_no_fortest_calls.sh [root]        live tree (default: the repository this script is in)
#
# Exit: 0 = clean, 1 = a call found / a scanner disagreement / a stale allowlist entry (or a self-test arm failed),
#       2 = usage / harness error.

set -u
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# file|exact call text|EXACT occurrences|reason
ALLOWLIST_TEXT='
src/net/block_tracker.h|m_clock->FreezeForTest(|1|inline wrapper FreezeClockForTest: a test seam delegating to the clock seam
src/net/block_tracker.h|m_clock->AdvanceForTest(|1|inline wrapper AdvanceClockForTest: a test seam delegating to the clock seam
src/rpc/server.h|m_rateLimiter.SetClockForTest(|1|inline wrapper SetRateLimiterClockForTest: a test seam delegating to the limiter clock seam
src/vdf/vdf_lottery_test.cpp|cs.SetTipForTest(|10|standalone test executable (make vdf_lottery_test): linked into no node binary; its ten fixture setups call the chainstate seam. Any new call raises the count and must be reviewed
src/core/node_context.cpp|download_clock->SetProjectionCheckerForTest(|1|the body of NodeContext::InstallProjectionCheckerForTest, itself a test seam gated by TestSeamAllow
src/rpc/server.cpp|ResetClusterStateForTests(|1|deliberate production use in CRPCServer::Start(): the cluster wait-state reset is reused on every server start (its comment says why); the name predates this guard, and renaming it is an RPC-server change
'

scan() {   # scan <root> <allowlist-text>; prints "path:line: call" per offender; exit 0 = clean, 1 = offenders
  # SCAN_DOCTOR (a deliberately broken scanner, for the self-test's differential arm) is read ONLY under --self-test.
  local doctor=""
  if [ "${SELF_TEST_ACTIVE:-}" = "1" ]; then doctor="${SCAN_DOCTOR:-}"; fi
  python3 -I - "$1" "$2" "$doctor" <<'PYEOF'
import os, re, sys

root, allow_text, doctor = sys.argv[1], sys.argv[2], sys.argv[3]
allow = {}
for ln in allow_text.splitlines():
    ln = ln.strip()
    if not ln:
        continue
    f, call, cnt, _reason = ln.split('|', 3)
    allow[(f, call)] = int(cnt)

EXTS = ('.cpp', '.h', '.hpp', '.cc')


def ident_before(src, i):
    """The identifier characters directly before index i ('' when none)."""
    j = i
    while j > 0 and (src[j - 1].isalnum() or src[j - 1] == '_'):
        j -= 1
    return src[j:i]


def strip(src):
    """Remove comments; blank string / char / raw-string contents. Newlines are preserved (line numbers hold)."""
    out = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        two = src[i:i + 2]
        if two == '//':
            while i < n:
                if src[i] == '\n':
                    if i > 0 and src[i - 1] == '\\':     # line splice continues the comment
                        out.append('\n'); i += 1; continue
                    break
                i += 1
            continue
        if two == '/*':
            j = src.find('*/', i + 2)
            j = n if j < 0 else j + 2
            out.append(re.sub(r'[^\n]', ' ', src[i:j]).replace('\n', '\n'))
            out.append(' ')
            i = j
            continue
        if c == '"':
            # raw string: R"delim( ... )delim"   (prefix R, u8R, LR, uR, UR directly before the quote)
            if ident_before(src, i) in ('R', 'u8R', 'uR', 'UR', 'LR'):    # the whole identifier is a raw prefix
                m = re.match(r'"([^\s()\\]{0,16})\(', src[i:])
                if m:
                    end = ')' + m.group(1) + '"'
                    j = src.find(end, i + m.end())
                    j = n if j < 0 else j + len(end)
                    out.append('""' + re.sub(r'[^\n]', ' ', src[i + 2:j]))
                    i = j
                    continue
            j = i + 1
            while j < n and src[j] != '"':
                j += 2 if src[j] == '\\' else 1
            out.append('"' + re.sub(r'[^\n]', ' ', src[i + 1:j]) + '"')
            i = j + 1
            continue
        if c == "'":
            tok = ident_before(src, i)
            if tok and tok[0].isdigit() and i + 1 < n and src[i + 1].isalnum():
                out.append(c); i += 1; continue          # digit separator inside a numeric token: 1'000, 0x1'F
            # character literal, optionally prefixed L / u / U / u8 (the prefix itself is emitted as code)
            j = i + 1
            while j < n and src[j] != "'" and src[j] != '\n':
                j += 2 if src[j] == '\\' else 1
            j = min(j, n)
            out.append("'" + re.sub(r'[^\n]', ' ', src[i + 1:j]))
            if j < n and src[j] == "'":
                out.append("'")
                i = j + 1
            else:
                i = j                                    # unclosed: the newline stays for the main loop
            continue
        out.append(c)
        i += 1
    return ''.join(out)


# A name ending ForTest, optionally followed by explicit template arguments, then the open parenthesis.
NAME_RE = re.compile(r'(?<![A-Za-z0-9_])([A-Za-z0-9_]*ForTests?)\s*(?:<[^;(){}]*>)?\s*\(')
KEYWORDS = {'return', 'throw', 'else', 'case', 'do', 'new', 'delete', 'co_return', 'co_yield', 'co_await', 'sizeof',
            'typeid', 'not', 'and', 'or', 'xor', 'if', 'while', 'for', 'switch', 'goto', 'using', 'typedef'}
QUALS = {'const', 'volatile', 'restrict', '__restrict', '__restrict__'}
TYPE_CALLS = {'decltype', 'typeof', '__typeof__'}                 # word( ... ) that IS a type
ATTR_CALLS = {'__attribute__', 'alignas', '__declspec'}           # word( ... ) that decorates a declaration
ACCESS = {'public', 'private', 'protected'}


def skip_ws_back(s, i):
    while i > 0 and s[i - 1].isspace():
        i -= 1
    return i


def is_member_access(s, name_pos):
    j = skip_ws_back(s, name_pos)
    return s[max(0, j - 2):j] == '->' or (j >= 1 and s[j - 1] == '.')


def receiver_start(s, name_pos):
    """Index where the receiver / qualifier chain before the name begins (== name_pos for a bare call)."""
    i = name_pos
    while True:
        j = skip_ws_back(s, i)
        if s[max(0, j - 2):j] in ('->', '::'):
            k = j - 2
        elif j >= 1 and s[j - 1] == '.':
            k = j - 1
        else:
            return i
        k = skip_ws_back(s, k)
        # the thing before the operator: an identifier, a call/index suffix `)` / `]`, or a template-id `>`
        if k >= 1 and s[k - 1] in ')]>':
            close = s[k - 1]
            open_ = {')': '(', ']': '[', '>': '<'}[close]
            depth = 0
            m = k - 1
            while m >= 0:
                if s[m] == close:
                    depth += 1
                elif s[m] == open_:
                    depth -= 1
                    if depth == 0:
                        break
                m -= 1
            if m < 0:
                return i
            k = skip_ws_back(s, m)
            while k >= 1 and (s[k - 1].isalnum() or s[k - 1] == '_'):
                k -= 1
            i = k
            continue
        m = k
        while m >= 1 and (s[m - 1].isalnum() or s[m - 1] == '_'):
            m -= 1
        if m == k:
            return i
        i = m


def skip_ws_back2(s, i):
    """Skip whitespace backwards. Second result True when the whitespace crossed a line break and the line before it
    is a preprocessor directive (a directive line is a declaration boundary)."""
    j = i
    while j > 0 and s[j - 1].isspace():
        j -= 1
    if '\n' in s[j:i]:
        ls = s.rfind('\n', 0, j) + 1
        if s[ls:j].lstrip().startswith('#'):
            return j, True
    return j, False


def match_back(s, close_pos, open_ch, close_ch):
    depth, m = 0, close_pos
    while m >= 0:
        if s[m] == close_ch:
            depth += 1
        elif s[m] == open_ch:
            depth -= 1
            if depth == 0:
                return m
        m -= 1
    return -1


def word_before(s, i):
    j = i
    while j > 0 and (s[j - 1].isalnum() or s[j - 1] == '_'):
        j -= 1
    return s[j:i], j


def is_declarator(s, rstart):
    """True when the bare / qualified name whose receiver chain starts at rstart is a declaration or definition.
    The run of type words before it must START at a statement or declaration boundary (file start, `;`, `{`, `}`,
    an access specifier's `:`, the `>` closing `template<...>`, a preprocessor line) and contain only type tokens:
    words, `*` / `&` / `&&`, template-ids, `decltype(...)`, attributes. Anything else (`=`, `(`, `,`, `?`, `||`,
    `!`, an operator, a keyword such as `return`) means an expression, i.e. a call. Within the run, `*` / `&` /
    `&&` with a type word on both sides is a binary operator (a call); `T&& Name(` and `T* Name(` are declarations.
    `unsigned` / `long` / `auto` / `decltype(...)` alone are types."""
    toks = []          # right to left: 'w' type word, 'q' cv-qualifier, '*' pointer / reference mark
    i = rstart
    while True:
        j, directive = skip_ws_back2(s, i)
        if directive or j == 0:
            break
        c = s[j - 1]
        if c in ';{}':
            break
        if c == ':':
            if s[max(0, j - 2):j] == '::':
                i = j - 2
                continue
            w, _ = word_before(s, skip_ws_back(s, j - 1))
            if w in ACCESS:
                break
            return False
        if c.isalnum() or c == '_':
            w, k = word_before(s, j)
            if w in KEYWORDS:
                return False
            toks.append('q' if w in QUALS else 'w')
            i = k
            continue
        if c == '*':
            toks.append('*')
            i = j - 1
            continue
        if c == '&':
            toks.append('*')
            i = j - 2 if s[max(0, j - 2):j] == '&&' else j - 1
            continue
        if c == ')':
            m = match_back(s, j - 1, '(', ')')
            if m < 0:
                return False
            w, k = word_before(s, skip_ws_back(s, m))
            if w in TYPE_CALLS:
                toks.append('w')
            elif w not in ATTR_CALLS:
                return False
            i = k
            continue
        if c == ']':
            if s[max(0, j - 2):j] != ']]':
                return False
            m = s.rfind('[[', 0, j)
            if m < 0:
                return False
            i = m
            continue
        if c == '>':
            m = match_back(s, j - 1, '<', '>')
            if m < 0:
                return False
            inner = s[m + 1:j - 1]
            if '&&' in inner or '||' in inner or any(ch in inner for ch in ';{}'):
                return False                       # a comparison, not template arguments
            w, k = word_before(s, skip_ws_back(s, m))
            if w == 'template':
                break
            if not w or w in KEYWORDS:
                return False
            toks.append('w')
            i = k
            continue
        return False
    toks.reverse()                                 # left to right
    if 'w' not in toks:
        return False
    for k, t in enumerate(toks):
        if t == '*' and 'w' in toks[:k] and 'w' in toks[k + 1:]:
            return False                           # `a * b * Name(`: a binary operator in the run
    return True


# Built-in differential: the plain member-call pattern. Every match of it in comment/literal-stripped code must be
# a call the scanner reported or allowlisted, whatever the declaration heuristic thinks. If the scanner ever sees
# fewer member calls than this regex, the scan fails ("scanner disagreement") instead of passing.
MEMBER_RE = re.compile(r'(\.|->)\s*([A-Za-z0-9_]*ForTests?)\s*(<[^;(){}]*>)?\s*\(')

findings = []
disagreements = []
counts = {}
for dp, dn, fn in os.walk(os.path.join(root, 'src')):
    for f in sorted(fn):
        if not f.endswith(EXTS):
            continue
        full = os.path.join(dp, f)
        rel = os.path.relpath(full, root).replace(os.sep, '/')
        if rel.startswith('src/test/'):
            continue
        try:
            src = open(full, 'rb').read().decode('latin-1')
        except OSError:
            continue
        if 'ForTest' not in src:
            continue
        code = strip(src)
        callpos = set()
        for m in NAME_RE.finditer(code):
            rs = receiver_start(code, m.start(1))
            if doctor == 'drop_member' and is_member_access(code, m.start(1)):
                continue                      # doctored scanner (self-test only): member calls are not seen
            # A member access (`.` or `->` before the name) is ALWAYS a call: the declaration heuristic is never
            # consulted for it, so no type-word shape before the receiver can hide a member call.
            if not is_member_access(code, m.start(1)) and is_declarator(code, rs):
                continue
            call = re.sub(r'\s+', '', code[rs:m.end()])
            line = code.count('\n', 0, m.start(1)) + 1
            callpos.add(m.start(1))
            key = (rel, call)
            counts[key] = counts.get(key, 0) + 1
            if key in allow and counts[key] <= allow[key]:
                continue
            findings.append('%s:%d: %s' % (rel, line, call))
        for mm in MEMBER_RE.finditer(code):
            if mm.start(2) not in callpos:
                disagreements.append('%s:%d: %s' % (rel, code.count('\n', 0, mm.start(2)) + 1,
                                                    re.sub(r'\s+', '', code[mm.start(1):mm.end()])))
stale = []
for (f, call), cnt in sorted(allow.items()):
    got = counts.get((f, call), 0)
    if got < cnt:
        stale.append('allowlist entry stale: %s | %s | expects %d call(s), found %d: update the count (or remove the entry)'
                     % (f, call, cnt, got))
for x in findings:
    print(x)
for x in stale:
    print(x)
for x in disagreements:
    print('scanner disagreement (a member call the plain regex sees and the scanner does not): ' + x)
sys.exit(1 if (findings or disagreements or stale) else 0)
PYEOF
}

# --- self-test: one doctored fixture per shape ---------------------------------------------------------------
self_test() {
  local d rc out
  export SELF_TEST_ACTIVE=1
  d="$(mktemp -d)" || exit 2
  trap 'rm -rf "$d"' EXIT
  local fixture_allow='
src/net/w.h|m_clock->FreezeForTest(|1|fixture wrapper
'
  mkdir -p "$d/clean/src/net" "$d/clean/src/test" "$d/clean/src/vdf"
  # CLEAN: definitions and declarations (plain, qualified, templated, ref-returning, attributed), comments in every
  # form, a ForTest name inside a string, an allowlisted wrapper, and calls under src/test/.
  cat > "$d/clean/src/net/a.cpp" <<'EOF'
void CFoo::SetBarForTest(bool on) { m_bar = on; }
static std::atomic<size_t>& CountsForTest() { static std::atomic<size_t> c{0}; return c; }
template <class T> T* MakeForTest(int n);
[[nodiscard]] bool ProbeForTest(int x) const;
unsigned CountUForTest();
void ResetClusterStateForTests();
static void CRPCServer::ResetOtherForTests() { m_x = 0; }
unsigned long long CountULLForTest();
decltype(auto) CountDForTest();
decltype(g()) CountDGForTest();
auto CountAForTest() -> int;
std::string&& RvalForTest();
class CPub { public: int GetPubForTest(); private: static const std::map<int, int>* const& MapForTest(); };
__attribute__((unused)) int AttrForTest();
#include <vector>
int AfterDirectiveForTest();
namespace n { inline constexpr int KForTest() { return 1; } }
// the test calls x.SetBarForTest(true) here
/* old: p->FreezeClockForTest(); */
/*
 * see tracker->FreezeClockForTest() in the test
 */
/* a comment */ int f() { return 1; }   // not t.SetBarForTest(true)
const char* r1 = u8R"x(x.SetBarForTest(1);)x"; const char* r2 = LR"(p->ResetForTest())"; const char* r3 = uR"(a.XForTest())";
int big = 1'000'000; int hx = 0x1'F; char q = '"'; char e = '\''; wchar_t w = L'x'; char16_t u = u'y';
const char* s = "a // b"; const char* t = "x.SetBarForTest(1)"; const char* u = R"(p->ResetForTest())";
int g() { return 2; }
EOF
  echo 'void SetBarForTest(bool on);' > "$d/clean/src/net/a.h"
  echo 'inline void FreezeClockForTest() { m_clock->FreezeForTest(); }' > "$d/clean/src/net/w.h"
  echo 'void t() { foo.SetBarForTest(true); Bar::ResetForTest(); ZapForTest(); }' > "$d/clean/src/test/t_tests.cpp"
  # BAD: one file per shape. Each must fire on its own.
  local shapes=(
    'member|void g() { tracker.SetBarForTest(true); }'
    'pointer|void g() { p->ResetThingForTest (); }'
    'bare|void g() { ZapForTest(); }'
    'qualified|void g() { CFoo::ResetForTest(); }'
    'split_arrow|void g() { p->\n    ResetForTest(); }'
    'split_dot|void g() { obj.\n    ResetForTest(); }'
    'after_return|int g() { return CountForTest(); }'
    'after_block_comment|/* c */ void g() { x.SetBarForTest(1); }'
    'star_line_with_code|/*\n * text\n */ void g() { x.SetBarForTest(1); }'
    'slash_in_string|void g() { const char* s = "//"; x.SetBarForTest(1); }'
    'in_header|inline void h() { m->FreezeClockForTest(); }'
    'test_named_not_exempt|void t() { cs.SetTipForTest(&x); }'
    'member_after_and|void f() { bool v = enabled && obj.ReadForTest(); }'
    'member_after_mul|void f() { int v = a * obj.ReadForTest(); }'
    'member_in_if_and|void g() { if (x && p->ZapForTest()) {} }'
    'member_after_cast|void g() { static_cast<CFoo*>(p)->ResetForTest(); }'
    'member_after_deref|void g() { (*p).ResetForTest(); }'
    'star_line_as_code|void g() {
  * see tracker->FreezeClockForTest() in the test
}'
    'bare_after_assign_and|void g() { x = a && ZapForTest(); }'
    'bare_in_bool_init|void g() { bool v = enabled && ZapForTest(); }'
    'bare_after_mul|void g() { int v = a * ZapForTest(); }'
    'bare_in_if_body|void g() { if (c) ZapForTest(); }'
    'bare_in_if_cond|void g() { if (c && ZapForTest()) {} }'
    'bare_in_args|void g() { foo(1, ZapForTest()); }'
    'bare_after_cast|void g() { int x = (int)ZapForTest(); }'
    'bare_ternary|void g() { int x = c ? ZapForTest() : 0; }'
    'bare_after_plus|void g() { int x = y + ZapForTest(); }'
    'bare_in_sizeof|static_assert(sizeof(ZapForTest()) >= 0);'
    'member_in_sizeof|static_assert(sizeof(x.SetBarForTest(true)) >= 0);'
    'bare_after_or|void g() { bool b = c || ZapForTest(); }'
    "wchar_prefix|void g() { auto c = L'x'; obj.ResetForTest(); }"
    "u16_prefix|void g() { auto c = u'x'; obj.ResetForTest(); }"
    "u32_prefix|void g() { auto c = U'x'; obj.ResetForTest(); }"
    "u8_prefix|void g() { auto c = u8'x'; obj.ResetForTest(); }"
    "digit_sep_dec|void g() { int n = 1'000; obj.ResetForTest(); }"
    "digit_sep_hex|void g() { int n = 0x1'F; obj.ResetForTest(); }"
    "digit_sep_many|void g() { long n = 1'000'000'000; obj.ResetForTest(); }"
    "unclosed_quote|#warning ' broken\nvoid g() { obj.ResetForTest(); }"
    "ident_ending_u8R|const char* s = FOOu8R\"x(\" ; x.ResetForTest(); \")x\";"
    "quote_char_then_call|void g() { char c = '\"'; obj.ResetForTest(); }"
    'suffix_tests_bare|void g() { ResetClusterStateForTests(); }'
    'suffix_tests_member|void g() { obj.ResetClusterStateForTests(); }'
    'suffix_tests_qualified|void g() { CRPCServer::ResetClusterStateForTests(); }'
    'member_assigned|void f() { v = obj.ReadForTest(); }'
    'member_returned|int f() { return obj.ReadForTest(); }'
    'member_plain|void g() { obj.ResetForTest(); }'
    'bare_returned|int f() { return ZapForTest(); }'
    'member_at_statement_start_mul|void g() { a * b.ReadForTest(); }'
    'member_at_statement_start_and|void g() { a && b->ZapForTest(); }'
    'bare_double_mul|void g() { a * b * ZapForTest(); }'
    'bare_after_macro_call|void g() { MY_MACRO(c) ZapForTest(); }'
    'bare_after_comparison|void g() { i < n && a > ZapForTest(); }'
    'bare_after_type_and_macro_call|void g() { int MY_MACRO(c) ZapForTest(); }'
    'member_template|void g() { obj.ResetForTest<int>(); }'
    'qualified_template|void g() { X::YForTest<T>(); }'
    'bare_template|void g() { ZForTest<T>(); }'
  )
  local s name body nfail=0
  mkdir -p "$d/bad/src/net" "$d/bad/src/test"
  for s in "${shapes[@]}"; do
    name="${s%%|*}"; body="${s#*|}"
    rm -rf "$d/shape"; mkdir -p "$d/shape/src/net"
    case "$name" in
      in_header) printf '%b\n' "$body" > "$d/shape/src/net/x.h" ;;
      test_named_not_exempt) mkdir -p "$d/shape/src/vdf"; printf '%b\n' "$body" > "$d/shape/src/vdf/x_test.cpp" ;;
      *) printf '%b\n' "$body" > "$d/shape/src/net/x.cpp" ;;
    esac
    out="$(scan "$d/shape" "")"; rc=$?
    if [ "$rc" -eq 0 ]; then echo "SELF-TEST FAIL: shape '$name' was NOT flagged (false-ok)"; nfail=1; fi
    # the primary scan must report the call itself; the differential is the backstop, not the detector
    if echo "$out" | grep -q 'scanner disagreement'; then echo "SELF-TEST FAIL: shape '$name' was reported only by the differential (the scanner missed it)"; nfail=1; fi
  done
  # an unclosed `'` keeps its newline: the call after it is reported on its own line (3), not on line 2
  rm -rf "$d/lineno"; mkdir -p "$d/lineno/src/net"
  printf '#warning '"'"' broken\n\nvoid g() { obj.ResetForTest(); }\n' > "$d/lineno/src/net/x.cpp"
  out="$(scan "$d/lineno" "")"; rc=$?
  if [ "$rc" -eq 0 ] || ! echo "$out" | grep -q '^src/net/x.cpp:3: obj.ResetForTest('; then echo "SELF-TEST FAIL: the line number after an unclosed quote is wrong: rc=$rc $out"; nfail=1; fi
  # a src/test/ file must not fire
  echo 'void t() { foo.SetBarForTest(true); }' > "$d/bad/src/test/t_tests.cpp"
  out="$(scan "$d/bad" "")"; rc=$?
  if [ "$rc" -ne 0 ]; then echo "SELF-TEST FAIL: a src/test/ file was flagged: $out"; nfail=1; fi
  # the allowlist branch: an allowlisted wrapper passes; a copied call, a comment-only needle and a call with a
  # different receiver (same file) fail.
  mkdir -p "$d/al_ok/src/net" "$d/al_copy/src/net" "$d/al_comment/src/net" "$d/al_other/src/net" "$d/al_file/src/net" "$d/al_cmt_pass/src/net"
  echo 'inline void FreezeClockForTest() { m_clock->FreezeForTest(); }' > "$d/al_ok/src/net/w.h"
  printf 'inline void FreezeClockForTest() { m_clock->FreezeForTest(); }\nvoid g() { m_clock->FreezeForTest(); }\n' > "$d/al_copy/src/net/w.h"
  printf '// m_clock->FreezeForTest(\nvoid g() { other->FreezeForTest(); }\n' > "$d/al_comment/src/net/w.h"
  echo 'void g() { m_other->FreezeForTest(); }' > "$d/al_other/src/net/w.h"
  echo 'inline void FreezeClockForTest() { m_clock->FreezeForTest(); }' > "$d/al_file/src/net/v.h"
  # the comment proof: the allowlisted wrapper PLUS a comment copy of its exact text, in the same file, still PASSES
  # (count 1: the comment is not counted). The old al_comment arm below fails only through its second receiver
  # (other->...), so it is kept as a receiver check and is not the comment proof.
  printf 'inline void FreezeClockForTest() { m_clock->FreezeForTest(); }\n// m_clock->FreezeForTest(\n/* m_clock->FreezeForTest( */\nconst char* s = "m_clock->FreezeForTest(";\n' > "$d/al_cmt_pass/src/net/w.h"
  out="$(scan "$d/al_cmt_pass" "$fixture_allow")"; rc=$?
  if [ "$rc" -ne 0 ]; then echo "SELF-TEST FAIL: the allowlisted wrapper plus a comment / string copy of its text was flagged (a comment must not be counted): $out"; nfail=1; fi
  out="$(scan "$d/al_ok" "$fixture_allow")"; rc=$?
  if [ "$rc" -ne 0 ]; then echo "SELF-TEST FAIL: the allowlisted wrapper was flagged: $out"; nfail=1; fi
  for s in al_copy al_comment al_other al_file; do
    out="$(scan "$d/$s" "$fixture_allow")"; rc=$?
    if [ "$rc" -eq 0 ]; then echo "SELF-TEST FAIL: allowlist arm '$s' was NOT flagged (false-ok)"; nfail=1; fi
  done
  # the differential: a doctored scanner that drops member calls must fail with a "scanner disagreement" (and the
  # undoctored scanner on the same tree reports the call normally, without one)
  mkdir -p "$d/diff/src/net"; echo 'void g() { obj.ResetForTest(); }' > "$d/diff/src/net/x.cpp"
  out="$(scan "$d/diff" "")"; rc=$?
  if [ "$rc" -eq 0 ] || echo "$out" | grep -q 'scanner disagreement'; then echo "SELF-TEST FAIL: differential control (undoctored) wrong: rc=$rc $out"; nfail=1; fi
  out="$(SCAN_DOCTOR=drop_member scan "$d/diff" "")"; rc=$?
  if [ "$rc" -eq 0 ] || ! echo "$out" | grep -q 'scanner disagreement'; then echo "SELF-TEST FAIL: a scanner that drops member calls was NOT caught by the differential: rc=$rc $out"; nfail=1; fi
  # an allowlist count is EXACT: more calls than the count fails (al_copy above), and so do fewer (stale entry)
  local high_allow='
src/net/w.h|m_clock->FreezeForTest(|2|fixture wrapper, count too high
'
  out="$(scan "$d/al_ok" "$high_allow")"; rc=$?
  if [ "$rc" -eq 0 ] || ! echo "$out" | grep -q 'allowlist entry stale'; then echo "SELF-TEST FAIL: an allowlist entry with a count above the actual calls was NOT reported stale: rc=$rc $out"; nfail=1; fi
  out="$(scan "$d/al_file" "$fixture_allow")"; rc=$?
  if [ "$rc" -eq 0 ] || ! echo "$out" | grep -q 'allowlist entry stale'; then echo "SELF-TEST FAIL: an allowlist entry whose file holds no such call was NOT reported stale: rc=$rc $out"; nfail=1; fi
  out="$(scan "$d/clean" "$fixture_allow")"; rc=$?
  if [ "$rc" -ne 0 ]; then echo "SELF-TEST FAIL: the clean fixture was flagged:"; echo "$out"; nfail=1; fi
  if [ "$nfail" -ne 0 ]; then exit 1; fi
  echo "check_no_fortest_calls self-test: OK (clean fixture passes; ${#shapes[@]} call shapes fire; src/test skipped; allowlist: wrapper passes (also with a comment copy), copy / comment-only / other receiver / other file / stale count fail; differential catches a scanner that drops member calls)"
  exit 0
}

if [ "${1:-}" = "--self-test" ]; then self_test; fi

unset SCAN_DOCTOR SELF_TEST_ACTIVE
ROOT="${1:-$(cd "$SCRIPT_DIR/.." && pwd)}"
if [ ! -d "$ROOT/src" ]; then echo "usage: $0 [--self-test | <repo root>]"; exit 2; fi
out="$(scan "$ROOT" "$ALLOWLIST_TEXT")"; rc=$?
if [ "$rc" -ne 0 ]; then
  echo "FAIL: a ...ForTest( call outside src/test/ (a test seam reached from production source):"
  echo "$out"
  exit 1
fi
echo "check_no_fortest_calls: OK (no ...ForTest( call outside src/test/ and the allowlist)"
exit 0
