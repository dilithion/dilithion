#!/usr/bin/env python3
# ==============================================================================
# check_admitheader_lock.py -- every AdmitHeader call holds cs_headers.
# ==============================================================================
#
# CHeadersManager::AdmitHeader (src/net/headers_manager.cpp) writes mapHeaders
# and requires its caller to hold cs_headers. There is deliberately no runtime
# assertion: the try_lock idiom is undefined behaviour on a std::mutex the
# calling thread owns. This guard is the enforcement.
#
# RULE: for every call of AdmitHeader in non-test src/, a
# `std::lock_guard` / `std::unique_lock` / `std::scoped_lock` on `cs_headers`
# must be declared earlier in a block that encloses the call, in the same
# body, with
#   * the declaration a statement of its own in that block (it follows ';',
#     '{', '}' or a label): a lock declared as the bare substatement of a
#     braceless if / for / while / else / do ends at its own semicolon and
#     governs nothing;
#   * every block between the lock's block and the call PROVABLY a plain
#     statement block (the body of if / for / while / switch / catch, of
#     else / do / try, or a bare compound statement). Anything else -- a lambda
#     body of any length or shape (captures, parameters, template heads,
#     requires-clauses, specifiers), an initializer, an unrecognised construct
#     -- fails closed: a lambda can run later, without the lock;
#   * no preprocessor conditional (#if / #ifdef / #ifndef / #elif / #else /
#     #endif) between the lock and the call: a lock under a conditional the
#     call is not under (e.g. `#if 0`) may not be compiled; and
#   * no `.unlock()` of that lock and no `cs_headers.unlock()` between the lock
#     and the call.
# The call census must be exactly EXPECTED_CALLS; any other count fails, so a
# new door is reviewed rather than silently accepted. Comments, string
# literals and character literals are blanked before the brace walk.
#
# Every non-test source of any C++ extension is walked for other callers, and
# the header (headers_manager.h) may hold the declaration only.
#
# LIMITS (stated, not hidden): the check is lexical. It does not follow a call
# into a helper that takes the lock for its caller, and it does not expand
# macros (a macro that declares the lock is not seen) -- such shapes FAIL, they
# never pass. It cannot tell the member cs_headers from a shadowing local of
# the same name, and it cannot prove the lock is held at runtime.
#
# SELF-TEST FIRST: synthetic shapes in both directions, then a mutation of the
# real file (the lock governing the BulkLoadHeaders door removed: exactly that
# door must be added to the violations). If a control misbehaves the guard
# exits 2 (UNMEASURED), never 0.
#
# usage: check_admitheader_lock.py [repo-root]     exit 0 PASS, 1 FAIL, 2 UNMEASURED
# ==============================================================================
import os
import re
import sys

# 8th door: BackfillActivatedAncestors (the header-map back-fill of a body-only reorg's intermediate blocks); it
# takes cs_headers for the whole store loop, and the loop is the only block between the lock and the call.
EXPECTED_CALLS = 8
SELF_TEST_SHAPES = [0]
ROOT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
TARGET = 'src/net/headers_manager.cpp'
DECL = 'src/net/headers_manager.h'
NL = chr(10)

LOCK_DECL = re.compile(
    r'\bstd::(?:lock_guard|unique_lock|scoped_lock)\s*(?:<[^;>]*>)?\s+(\w+)\s*[({]\s*cs_headers\s*[)}]')
CALL = re.compile(r'(?<![\w:])AdmitHeader\s*\(')
DEFN = re.compile(r'\bCHeadersManager::AdmitHeader\s*\(')
PP_COND = re.compile(r'^[ \t]*#[ \t]*(?:if|ifdef|ifndef|elif|elifdef|elifndef|else|endif)\b', re.M)
CONTROL_KEYWORDS = ('if', 'for', 'while', 'switch', 'catch')
PLAIN_AFTER_WORD = ('else', 'do', 'try')
SOURCE_EXTENSIONS = ('.cpp', '.cc', '.cxx', '.c++', '.h', '.hh', '.hpp', '.hxx', '.ipp', '.inl', '.tpp')


def blank(text):
    """Blank comments, string literals (raw strings included) and character
    literals, keeping every newline and every offset."""
    out = list(text)
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ''
        if c == '/' and nxt == '/':
            j = text.find(NL, i)
            j = n if j < 0 else j
            for k in range(i, j):
                out[k] = ' '
            i = j
        elif c == '/' and nxt == '*':
            j = text.find('*/', i + 2)
            j = n if j < 0 else j + 2
            for k in range(i, j):
                if out[k] != NL:
                    out[k] = ' '
            i = j
        elif c == 'R' and nxt == '"' and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == '_')):
            m = re.match(r'R"([^()\\\s]{0,16})\(', text[i:])
            if not m:
                i += 1
                continue
            end = text.find(')' + m.group(1) + '"', i + m.end())
            end = n if end < 0 else end + len(m.group(1)) + 2
            for k in range(i, end):
                if out[k] != NL:
                    out[k] = ' '
            i = end
        elif c == '"' or (c == "'" and not (i > 0 and text[i - 1].isalnum())):
            j = i + 1
            while j < n and text[j] != c:
                if text[j] == '\\':
                    j += 1
                elif text[j] == NL:
                    break
                j += 1
            for k in range(i, min(j + 1, n)):
                if out[k] != NL:
                    out[k] = ' '
            i = j + 1
        else:
            i += 1
    return ''.join(out)


def brace_pairs(code):
    pairs, stack = {}, []
    for i, ch in enumerate(code):
        if ch == '{':
            stack.append(i)
        elif ch == '}' and stack:
            pairs[stack.pop()] = i
    return pairs


def enclosing(pairs, pos):
    """Opening-brace offsets of every block that encloses pos, innermost first."""
    return sorted((o for o, c in pairs.items() if o < pos < c), reverse=True)


def matching_open_paren(code, close_idx):
    depth = 0
    for k in range(close_idx, -1, -1):
        if code[k] == ')':
            depth += 1
        elif code[k] == '(':
            depth -= 1
            if depth == 0:
                return k
    return -1


def is_plain_block(code, o):
    """True only for a '{' that PROVABLY opens a plain statement block: the
    body of if / for / while / switch / catch (an `if constexpr` too), of
    else / do / try, or a bare compound statement (after ';', '{', '}' or a
    label). A lambda body, an initializer or anything unrecognised is False
    (fails closed); no character window is involved."""
    j = o - 1
    while j >= 0 and code[j].isspace():
        j -= 1
    if j < 0:
        return True
    ch = code[j]
    if ch in ';{}':
        return True
    if ch == ':':
        return not (j > 0 and code[j - 1] == ':')
    if ch == ')':
        k = matching_open_paren(code, j)
        if k < 0:
            return False
        m = re.search(r'(\w+)\s*$', code[:k])
        if not m:
            return False
        if m.group(1) == 'constexpr':
            m2 = re.search(r'(\w+)\s+constexpr\s*$', code[:k])
            return bool(m2 and m2.group(1) == 'if')
        return m.group(1) in CONTROL_KEYWORDS
    m = re.search(r'(\w+)$', code[:j + 1])
    return bool(m and m.group(1) in PLAIN_AFTER_WORD)


def heads_a_statement(code, pos):
    """True when the lock declaration at pos is a statement of its own in its
    block: what precedes it (an optional `const` aside) is ';', '{', '}' or a
    label. A declaration that is the bare substatement of a braceless if /
    for / while / else / do (or anything else) is False: its scope ends at its
    own semicolon."""
    head = code[:pos].rstrip()
    while True:  # a preprocessor directive line is not a token of the statement
        nl = head.rfind(NL)
        if not head[nl + 1:].lstrip().startswith('#'):
            break
        head = head[:nl + 1].rstrip() if nl >= 0 else ''
    if head.endswith('const') and (len(head) == 5 or not (head[-6].isalnum() or head[-6] == '_')):
        head = head[:-5].rstrip()
    if not head:
        return True
    ch = head[-1]
    if ch in ';{}':
        return True
    if ch == ':':
        return not head.endswith('::')
    return False


def analyse(text, name):
    """(violations, call count, {call line: offset of the lock governing it})."""
    code = blank(text)
    pairs = brace_pairs(code)
    locks = [(m.start(), m.group(1)) for m in LOCK_DECL.finditer(code)]
    defs = {m.start() + len('CHeadersManager::') for m in DEFN.finditer(code)}
    calls = [m.start() for m in CALL.finditer(code) if m.start() not in defs]
    bad, governed = [], {}
    for c in calls:
        line = code.count(NL, 0, c) + 1
        chain = enclosing(pairs, c)
        ok = False
        why = 'no cs_headers lock declared in an enclosing block before the call'
        for pos, var in locks:
            if pos >= c:
                continue
            lchain = enclosing(pairs, pos)
            if not lchain or lchain[0] not in chain:
                continue  # the lock's block does not enclose the call
            if not heads_a_statement(code, pos):
                why = 'the lock is the bare substatement of a braceless statement (its scope ends at its semicolon)'
                continue
            nested = [o for o in chain if o > lchain[0]]
            if not all(is_plain_block(code, o) for o in nested):
                why = ('the call is inside a block that is not provably a plain statement block '
                       '(a lambda, an initializer or an unknown construct) nested under the lock')
                continue
            seg = code[pos:c]
            if PP_COND.search(seg):
                why = 'a preprocessor conditional lies between the lock and the call'
                continue
            if re.search(r'\b' + re.escape(var) + r'\s*\.\s*unlock\s*\(', seg) or \
               re.search(r'\bcs_headers\s*\.\s*unlock\s*\(', seg):
                why = 'the lock is released before the call'
                continue
            ok = True
            governed[line] = pos
            break
        if not ok:
            bad.append('%s:%d: %s' % (name, line, why))
    return bad, len(calls), governed


def self_test(real):
    """(failures, note). A failure means the guard cannot be trusted
    (UNMEASURED). The note reports a control that could not be built because
    the real file already fails at that door (reported, never hidden)."""
    fn = 'bool CHeadersManager::AdmitHeader(const uint256& h, const X& d, const char* door) { return true; }' + NL
    shapes = {
        'good-nested': (fn + 'void A() {\n std::lock_guard<std::mutex> lock(cs_headers);\n if (x) {\n'
                        '  if (!AdmitHeader(h, d, "a")) { return; }\n }\n}\n', 0),
        'good-braces-in-strings-and-comments': (fn + 'void A() {\n std::lock_guard<std::mutex> lock(cs_headers);\n'
                        ' std::cerr << "}" << \'}\'; // }\n /* } */ AdmitHeader(h, d, "}");\n}\n', 0),
        'bad-no-lock': (fn + 'void A() {\n if (!AdmitHeader(h, d, "a")) return;\n}\n', 1),
        'bad-sibling-scope': (fn + 'void A() {\n { std::lock_guard<std::mutex> lock(cs_headers); f(); }\n'
                        ' AdmitHeader(h, d, "a");\n}\n', 1),
        'bad-other-mutex': (fn + 'void A() {\n std::lock_guard<std::mutex> lock(cs_other);\n AdmitHeader(h, d, "a");\n}\n', 1),
        'bad-lambda': (fn + 'void A() {\n std::lock_guard<std::mutex> lock(cs_headers);\n'
                        ' auto f = [this](int k) { AdmitHeader(h, d, "a"); };\n q(f);\n}\n', 1),
        'bad-unlocked': (fn + 'void A() {\n std::unique_lock<std::mutex> lk(cs_headers);\n lk.unlock();\n'
                        ' AdmitHeader(h, d, "a");\n}\n', 1),
        'bad-lock-after-call': (fn + 'void A() {\n AdmitHeader(h, d, "a");\n std::lock_guard<std::mutex> lock(cs_headers);\n}\n', 1),
        # Fold round 3 (Amendment L1-D 1f): the three holes, both directions.
        'bad-if0-lock': (fn + 'void A() {\n#if 0\n std::lock_guard<std::mutex> lock(cs_headers);\n#endif\n'
                         ' AdmitHeader(h, d, "a");\n}\n', 1),
        'bad-ifdef-else-lock': (fn + 'void A() {\n#ifdef X\n std::lock_guard<std::mutex> lock(cs_headers);\n#else\n'
                                ' f();\n#endif\n AdmitHeader(h, d, "a");\n}\n', 1),
        'good-lock-and-call-in-one-region': (fn + 'void A() {\n#ifdef X\n std::lock_guard<std::mutex> lock(cs_headers);\n'
                                             ' AdmitHeader(h, d, "a");\n#endif\n}\n', 0),
        'bad-braceless-if': (fn + 'void A() {\n if (x) std::lock_guard<std::mutex> lock(cs_headers);\n'
                             ' AdmitHeader(h, d, "a");\n}\n', 1),
        'bad-braceless-for': (fn + 'void A() {\n for (int i = 0; i < 1; ++i) std::lock_guard<std::mutex> lock(cs_headers);\n'
                              ' AdmitHeader(h, d, "a");\n}\n', 1),
        'bad-braceless-else': (fn + 'void A() {\n if (y) { f(); } else std::lock_guard<std::mutex> lock(cs_headers);\n'
                               ' AdmitHeader(h, d, "a");\n}\n', 1),
        'good-braced-if-and-const': (fn + 'void A() {\n if (x) {\n  const std::lock_guard<std::mutex> lock(cs_headers);\n'
                                     '  AdmitHeader(h, d, "a");\n }\n}\n', 0),
        'bad-long-lambda': (fn + 'void A() {\n std::lock_guard<std::mutex> lock(cs_headers);\n auto f = [this](' +
                            ', '.join('int parameter_number_%02d' % i for i in range(20)) +
                            ') { AdmitHeader(h, d, "a"); };\n q(f);\n}\n', 1),
        'bad-template-lambda': (fn + 'void A() {\n std::lock_guard<std::mutex> lock(cs_headers);\n'
                                ' auto f = []<typename T>(T k) requires C<T> { AdmitHeader(h, d, "a"); };\n q(f);\n}\n', 1),
        'bad-capture-only-lambda': (fn + 'void A() {\n std::lock_guard<std::mutex> lock(cs_headers);\n'
                                    ' auto f = [&] { AdmitHeader(h, d, "a"); };\n q(f);\n}\n', 1),
        'good-control-blocks': (fn + 'void A() {\n std::lock_guard<std::mutex> lock(cs_headers);\n'
                                ' for (auto& x : xs) {\n  if (x) { AdmitHeader(h, d, "a"); } else if (y) {\n'
                                '   AdmitHeader(h, d, "b");\n  } else { do { AdmitHeader(h, d, "c"); } while (z); }\n }\n'
                                ' switch (k) { case 1: { AdmitHeader(h, d, "d"); break; } default: break; }\n'
                                ' try { AdmitHeader(h, d, "e"); } catch (...) { }\n}\n', 0),
    }
    SELF_TEST_SHAPES[0] = len(shapes)
    failures = []
    for name, (txt, want) in shapes.items():
        got, _, _ = analyse(txt, name)
        if len(got) != want:
            failures.append('%s: want %d violation(s), got %d %s' % (name, want, len(got), got))
    base, _, governed = analyse(real, 'real')
    code = blank(real)
    bl = code.find('void CHeadersManager::BulkLoadHeaders(')
    door = [m.start() for m in CALL.finditer(code) if m.start() > bl] if bl >= 0 else []
    if not door:
        failures.append('real-file control: the BulkLoadHeaders door was not found')
        return failures, ''
    door_line = code.count(NL, 0, door[0]) + 1
    if door_line not in governed:
        return failures, 'real-file control not built: the BulkLoadHeaders door (line %d) already fails' % door_line
    at = governed[door_line]
    end = real.find(';', at) + 1
    mutated = real[:at] + '/* lock removed by the self-test */' + real[end:]
    got, _, _ = analyse(mutated, 'real')
    added = sorted(set(got) - set(base))
    if len(added) != 1 or (':%d:' % door_line) not in added[0] or not set(base) <= set(got):
        failures.append('real-file control: removing the BulkLoadHeaders lock must add exactly that door; added %s' % added)
    # The same door, with its lock (1) under `#if 0` and (2) the bare
    # substatement of a braceless `if`: each must add exactly that door.
    decl = real[at:end]
    for label, replacement in (('wrapped in #if 0', NL + '#if 0' + NL + decl + NL + '#endif' + NL),
                               ('made a braceless if-substatement', 'if (true) ' + decl)):
        mutated = real[:at] + replacement + real[end:]
        got, _, _ = analyse(mutated, 'real')
        added = sorted(set(got) - set(base))
        if len(added) != 1 or not set(base) <= set(got):
            failures.append('real-file control: the BulkLoadHeaders lock %s must add exactly that door; added %s'
                            % (label, added))
    return failures, ''


def main():
    path = os.path.join(ROOT, TARGET)
    try:
        real = open(path, encoding='utf-8', errors='replace').read()
    except OSError as e:
        print('check_admitheader_lock: UNMEASURED: cannot read %s (%s)' % (path, e))
        return 2
    failures, note = self_test(real)
    if note:
        print('check_admitheader_lock: note: ' + note)
    if failures:
        print('check_admitheader_lock: UNMEASURED: the self-test failed:')
        for f in failures:
            print('  ' + f)
        return 2
    bad, ncalls, _ = analyse(real, TARGET)
    others = []
    try:
        decl = open(os.path.join(ROOT, DECL), encoding='utf-8', errors='replace').read()
    except OSError as e:
        print('check_admitheader_lock: UNMEASURED: cannot read %s (%s)' % (DECL, e))
        return 2
    if len(CALL.findall(blank(decl))) != 1:
        others.append('%s (must hold only the declaration; found %d occurrences)' % (DECL, len(CALL.findall(blank(decl)))))
    for base, _dirs, files in os.walk(os.path.join(ROOT, 'src')):
        rel_base = os.path.relpath(base, ROOT).replace('\\', '/')
        if rel_base == 'src/test' or rel_base.startswith('src/test/'):
            continue
        for f in files:
            if not f.lower().endswith(SOURCE_EXTENSIONS):
                continue
            rel = (rel_base + '/' + f)
            if rel in (TARGET, DECL):
                continue
            t = open(os.path.join(base, f), encoding='utf-8', errors='replace').read()
            if 'AdmitHeader' in t and CALL.search(blank(t)):
                others.append(rel)
    ok = not bad and ncalls == EXPECTED_CALLS and not others
    print('check_admitheader_lock: %s: %d call site(s) (want %d); violations=%s; other non-test callers=%s; '
          'self-test: %d synthetic shapes%s' % (
              'PASS' if ok else 'FAIL', ncalls, EXPECTED_CALLS, bad, others, SELF_TEST_SHAPES[0],
              '' if note else ' and three real-file controls (lock removed, under #if 0, braceless) behaved'))
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
