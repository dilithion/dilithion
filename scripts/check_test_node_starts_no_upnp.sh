#!/usr/bin/env bash
# check_test_node_starts_no_upnp.sh - every node start in the tracked tree passes --no-upnp (or is allow-listed).
#
# WHY. At EOF a node answers YES to the UPnP prompt (src/node/dilithion-node.cpp:5594-5626, the empty-answer branch at
# :5616; same shape in src/node/dilv-node.cpp:5430-5458). A script that starts a node with stdin closed, redirected from
# /dev/null, or backgrounded therefore asks the developer's or runner's router for a PERMANENT port mapping. The fix is
# one flag on every start: --no-upnp.
#
# SCOPE. Every tracked file (git ls-files) of type *.sh *.bash *.bat *.cmd *.ps1 *.py *.yml *.yaml *.service *.mk and any
# Makefile, anywhere in the tree (root, scripts/, tools/, test/, .github/, systemd/ ...). A new script anywhere is seen.
#
# RULE. A "start" is a statement whose command word is a node binary (dilithion-node / dilv-node with any path or .exe, a
# variable named like a binary: $NODE $BIN $BINARY $node_bin $DILITHION_NODE ..., a Python argv list whose first element
# is a binary-ish name or a literal node path) or any segment that mentions a node binary next to a start flag. NO network
# flag is needed to be checked: a bare `./dilithion-node --mine &` is a start. After one-level expansion of same-file
# variables ($NOPEER, $NODE_ARGS ...) a start must carry:
#   * --no-upnp, or
#   * --relay-only. Allowed because the prompt is guarded by `!config.upnp_prompted && !config.relay_only`
#     (dilithion-node.cpp:5594, dilv-node.cpp:5430) and `upnp_enabled` defaults false (dilithion-node.cpp:647,
#     dilv-node.cpp:649), so a relay-only node never prompts and never maps; or
#   * a `upnp-guard-ok: <reason>` comment on the statement or the line above it (used where a pty run feeds an explicit
#     'n' answer to the prompt, so the flag would shift the scripted answers); or
#   * be --help / --version only; or
#   * match an entry of ALLOW_LIST below (file glob | statement regex | reason).
# An env-assignment value (STUB_X="/usr/bin/dilithion-node --mine" helper ...) is data, not a start: only the command word and
# its arguments are read. A wrapper that takes the node binary as an argument is still a start.
# A start whose flags cannot be resolved (variable not defined in the file, argv built elsewhere) is FLAGGED: fix it, add
# the flag where the argv is built, or allow-list it with a reason. Statements that only print, grep or read a node source
# file are not starts.
#
#   scripts/check_test_node_starts_no_upnp.sh --self-test   plants violations in a scratch tree, each must fire
#   scripts/check_test_node_starts_no_upnp.sh               live tree (git ls-files)
#   scripts/check_test_node_starts_no_upnp.sh --root DIR    another checkout (git ls-files, else every file under DIR)
set -u
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIVE_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
SELF="scripts/check_test_node_starts_no_upnp.sh"
FAILS=0

# file glob | statement regex (ERE, matched against the reported statement) | reason. One entry per line.
ALLOW_LIST='
scripts/update-node-2025-11-07.sh|.|datacenter host, no router; changing production start paths needs Will'"'"'s yes
restart-seed-node.sh|.|datacenter host, no router; changing production start paths needs Will'"'"'s yes
*/restart-seed-node.sh|.|datacenter host, no router; changing production start paths needs Will'"'"'s yes
run-*-seed*.sh|.|datacenter host, no router; changing production start paths needs Will'"'"'s yes
*/run-*-seed*.sh|.|datacenter host, no router; changing production start paths needs Will'"'"'s yes
*.service|.|datacenter host, no router; changing production start paths needs Will'"'"'s yes
vps-deployment/*.sh|.|datacenter host, no router; changing production start paths needs Will'"'"'s yes
SETUP-*.bat|.|shipped end-user launcher run from the user'"'"'s own console, which answers the UPnP prompt; changing shipped launchers needs Will'"'"'s yes
START-*.bat|.|shipped end-user launcher run from the user'"'"'s own console, which answers the UPnP prompt; changing shipped launchers needs Will'"'"'s yes
setup-and-start.sh|.|shipped end-user launcher run from the user'"'"'s own console, which answers the UPnP prompt; changing shipped launchers needs Will'"'"'s yes
start-*.sh|.|shipped end-user launcher run from the user'"'"'s own console, which answers the UPnP prompt; changing shipped launchers needs Will'"'"'s yes
package-*linux-release.sh|.|shipped release wrapper that passes the user'"'"'s own arguments through ($@) from their console; changing it needs Will'"'"'s yes
scripts/check_chainparams_leak_guard.sh|.|$BIN is ./test_dilithion (line 42), a unit-test binary, not a node
scripts/ci/sanitizer_gate.sh|.|$bin is the <test binary> argument (usage line 25), a unit-test binary, not a node
scripts/ci/ubsan_positive_control.sh|.|$bin is the compiled ubsan_positive_control.cpp probe, not a node
scripts/run_test_suites.sh|.|$bin is ./test_dilithion or ./<suite> (lines 836-856), unit-test binaries, not a node
scripts/cnode_uaf_arms.sh|.|$BIN is the cnode_uaf_arms test binary (usage line 213), not a node
scripts/dilcrash_v452_arms.sh|.|$bin resolves the dilcrash_v452_*_tests unit-test binaries (resolve_exe), not a node
scripts/wallet_newer_format_test.sh|REQUESTED=\(dilithion-node dilv-node\)|line 42 is the default list of binary NAMES to resolve, not a start; the real starts in that script carry --no-upnp and its own self-check counts them
'

fail() { echo "FAIL: $1"; FAILS=$((FAILS + 1)); }

allowed() {  # <rel> <report line>: 0 when an ALLOW_LIST entry covers it
    local rel="$1" line="$2" glob rx rest
    while IFS= read -r entry; do
        [ -z "$entry" ] && continue
        glob="${entry%%|*}"; rest="${entry#*|}"; rx="${rest%%|*}"
        # shellcheck disable=SC2254
        case "$rel" in $glob) if printf '%s' "$line" | grep -Eq -- "$rx"; then return 0; fi ;; esac
    done <<EOF
$ALLOW_LIST
EOF
    return 1
}

AWK_PROG='
function expand(s,   out, tok, pre, name, pass) {
    for (pass = 0; pass < 3; pass++) {
        out = ""
        while (match(s, /[$]\{?[A-Za-z_][A-Za-z0-9_]*\}?/)) {
            tok = substr(s, RSTART, RLENGTH); pre = substr(s, 1, RSTART - 1)
            s = substr(s, RSTART + RLENGTH)
            name = tok; gsub(/[${}]/, "", name)
            out = out pre ((name in vars) ? vars[name] : "@" name)
        }
        s = out s
    }
    return s
}
function trimq(s) { gsub(/["\047]/, "", s); return s }
function isnode(tok,   b, v, vnm, key, val) {
    tok = trimq(tok)
    if (tok == "") return 0
    b = tok; sub(/^.*[\/\\]/, "", b)
    if (b ~ /^(dilithion-node|dilv-node)([.]exe)?$/) return 1
    if (tok ~ /^[$]/) {
        v = tolower(tok)
        if (v ~ /^[$][{]?[a-z0-9_]*(node|bin|exe|binary)[a-z0-9_]*[}]?$/ && v !~ /dir|_path_|paths/) {
            vnm = v; gsub(/[${}]/, "", vnm)
            for (key in vars) if (tolower(key) == vnm) {
                val = expand(vars[key])
                if (val !~ /dilithion-node|dilv-node/ && val ~ /[.]\/[A-Za-z_]/) return 0
            }
            return 1
        }
    }
    return 0
}
function okflags(e, st) {
    if (e ~ /(^|[ \t"\047,])--?upnp([= \t"\047,]|$)/) return 0
    if (e ~ /--?no-upnp|--?relay-only/) return 1
    if (e ~ /(^|[ \t"\047])(--?help|-h|--?version|-v)([ \t"\047]|$)/) return 1
    if (raw[start] ~ /upnp-guard-ok:/ || (start > 1 && raw[start - 1] ~ /upnp-guard-ok:/)) return 1
    if (st ~ /upnp-guard-ok:/) return 1
    return 0
}
function report(msg) {
    gsub(/[ \t]+/, " ", msg)
    printf "%s:%d: node start without --no-upnp: %s\n", FNAME, start, substr(msg, 1, 150)
}
{ raw[NR] = $0
  l = $0
  if (l ~ /^[ \t]*#/) l = ""
  else if (isbat && l ~ /^[ \t]*(@?[Rr][Ee][Mm]([ \t]|$)|::)/) l = ""
  else if (!ispy && !isbat) sub(/[ \t]+#[ \t].*$/, "", l)
  else if (ispy) sub(/[ \t]+#[ \t].*$/, "", l)
  code[NR] = l }
BEGIN { ispy = (FNAME ~ /[.]py$/); isbat = (FNAME ~ /[.](bat|cmd)$/); isps = (FNAME ~ /[.]ps1$/) }
END {
    for (i = 1; i <= NR; i++) {
        s = code[i]
        if (s ~ /^[ \t]*(export[ \t]+)?[A-Za-z_][A-Za-z0-9_]*[+]?=/) {
            a = s; sub(/^[ \t]*(export[ \t]+)?/, "", a)
            nm = substr(a, 1, index(a, "=") - 1)
            v = substr(a, index(a, "=") + 1); gsub(/["\047]/, "", v)
            if (nm ~ /[+]$/) { sub(/[+]$/, "", nm); vars[nm] = vars[nm] " " v } else vars[nm] = v
        }
    }
    for (i = 1; i <= NR; i++) {
        start = i; stmt = code[i]; n = 1
        if (stmt == "") continue
        while (n < 40) {
            cont = 0
            if (ispy) { o = stmt; gsub(/"[^"]*"|\047[^\047]*\047/, "", o); c = o; if (gsub(/[\[({]/, "", o) > gsub(/[\])}]/, "", c)) cont = 1 }
            else if (isbat) { if (stmt ~ /\^[ \t]*$/) { sub(/\^[ \t]*$/, " ", stmt); cont = 1 } }
            else if (isps) { if (stmt ~ /`[ \t]*$/) { sub(/`[ \t]*$/, " ", stmt); cont = 1 } }
            else if (stmt ~ /\\[ \t]*$/) { sub(/\\[ \t]*$/, " ", stmt); cont = 1 }
            if (!cont || start + n > NR) break
            stmt = stmt " " code[start + n]; n++
        }
        i = start + n - 1
        t = stmt
        gsub(/dilithion-node[.]cpp|dilv-node[.]cpp|dilithion-node_[a-z]+[.]cpp|dilv-node_[a-z]+[.]cpp/, "", t)
        if (ispy) {
            lt = tolower(t)
            if (lt ~ /^[ \t]*(print|log|logger|assert|raise|self[.]log)/) continue
            cand = 0
            if (match(lt, /[\[][ \t]*(self[.])?[a-z_.]+(\(\))?[ \t]*,/)) {
                id = substr(lt, RSTART, RLENGTH); gsub(/[\[ \t,()]/, "", id); sub(/^self[.]/, "", id)
                if (id ~ /^([a-z0-9_]*_)?(node|bin|exe|binary)(_[a-z0-9]+)?$/ || id ~ /^_?find_binary$/) cand = 1
            }
            if (lt ~ /[\[][ \t]*f?["\047][^"\047]*(dilithion-node|dilv-node)/) cand = 1
            if (lt ~ /(dilithion-node|dilv-node)/ && lt ~ /["\047 ]--?(mine|datadir|regtest|testnet|connect|rpcport|relay-only)/ && lt !~ /^[ \t]*["\047]/) cand = 1
            if (!cand) continue
            if (okflags(t, stmt)) continue
            vn = ""
            if (match(t, /^[ \t]*[A-Za-z_][A-Za-z0-9_.]*[ \t]*=/)) { vn = substr(t, RSTART, RLENGTH); gsub(/[ \t=]/, "", vn) }
            ok = 0
            if (vn != "") for (j = start + n; j <= NR && j <= start + n + 40; j++) {
                if (index(code[j], vn) && code[j] ~ /--?no-upnp|--?relay-only/) { ok = 1; break }
            }
            if (ok) continue
            report(stmt)
            continue
        }
        u = t
        gsub(/[0-9]*>&[0-9]*/, "", u); gsub(/&>/, ">", u)
        sub(/^[ \t]*Exec[A-Za-z]*=[-@+!:]*/, "", u)
        if (u ~ /^[ \t]*(export[ \t]+|local[ \t]+|declare[ \t]+)?[A-Za-z_][A-Za-z0-9_]*[+]?=[(]/) continue
        fw = u; sub(/^[ \t]+/, "", fw); sub(/[ \t].*$/, "", fw)
        if (tolower(fw) ~ /^(echo|printf|log|log_info|log_error|log_success|log_warn|pass|fail|info|warn|die|write-host|write-output|rule)$/) {
            gsub(/"[^"]*"|\047[^\047]*\047/, "", u)
        }
        nseg = split(u, segs, /&&|\|\||[;|&(`]|[$]\(/)
        for (k = 1; k <= nseg; k++) {
            seg = segs[k]
            m = split(seg, w, /[ \t]+/)
            i2 = 1; lastwasstart = 0
            while (i2 <= m) {
                x = w[i2]; sub(/^[@+]+/, "", x)
                if (x == "") { i2++; continue }
                lx = tolower(x)
                if (lx ~ /^(nohup|exec|sudo|time|env|start|call|wine|then|do|else|if|!|-|run:|-filepath|start-process|command|\/b|\/min|\/wait|\/max|\/low|setsid|stdbuf|nice|cmd|\/c|-wait|-nonewwindow|-windowstyle|hidden)$/) { lastwasstart = (lx == "start"); i2++; continue }
                if (lx == "timeout") {
                    i2++
                    while (i2 <= m && w[i2] ~ /^-/) i2 += (w[i2] ~ /^(-k|-s|--kill-after|--signal)$/) ? 2 : 1
                    i2++; continue
                }
                if (x ~ /^[A-Za-z_][A-Za-z0-9_]*=/) { i2++; continue }
                if (lastwasstart && x ~ /^"[^"]*"$/ && !isnode(x)) { lastwasstart = 0; i2++; continue }
                break
            }
            if (i2 > m) continue
            tok = w[i2]; sub(/^[@+]+/, "", tok)
            rest = ""
            for (q = i2; q <= m; q++) rest = rest " " w[q]
            cand = 0
            if (isnode(tok)) cand = 1
            else if (tolower(tok) !~ /^(echo|printf|grep|rule|cat|sed|awk|head|tail|strings|ls|log|log_info|log_error|log_success|log_warn|pass|fail|info|warn|die|set|write-host|write-output|name:|description:|test|\[|\[\[|chmod|chown|cp|mv|tar|scp|stat|file|wc|du|rm|mkdir|touch|ln|pkill|killall|kill|pgrep|which|type|taskkill|tasklist|copy|del|xcopy|move|if)$/ \
                     && rest ~ /dilithion-node|dilv-node/ && rest ~ /(^|[ \t"\047])-{1,2}(mine|datadir|regtest|testnet|connect|rpcport|relay-only|addnode|threads)/) cand = 1
            if (!cand) continue
            e = expand(rest)
            if (okflags(e, stmt)) continue
            report(stmt)
            break
        }
    }
}'

list_files() {  # <root>: tracked files of the scanned types (git ls-files; every file under root when not a git tree)
    local root="$1"
    if git -C "$root" rev-parse --git-dir >/dev/null 2>&1; then
        git -C "$root" ls-files -- '*.sh' '*.bash' '*.bat' '*.cmd' '*.ps1' '*.py' '*.yml' '*.yaml' '*.service' '*.mk' \
            'Makefile' '*/Makefile' 'Makefile.*' '*/Makefile.*'
    else
        (cd "$root" && find . -type f \( -name '*.sh' -o -name '*.bash' -o -name '*.bat' -o -name '*.cmd' -o -name '*.ps1' \
            -o -name '*.py' -o -name '*.yml' -o -name '*.yaml' -o -name '*.service' -o -name '*.mk' -o -name 'Makefile' \
            -o -name 'Makefile.*' \) | sed 's|^\./||')
    fi
}

scan_tree() {  # <root>: sets FAILS, prints each violation
    local root="$1" rel f out line
    while IFS= read -r rel; do
        [ -n "$rel" ] || continue
        f="$root/$rel"
        [ -f "$f" ] || continue
        [ "$rel" = "$SELF" ] && continue
        [ "$rel" = "check_test_node_starts_no_upnp.sh" ] && continue
        out="$(awk -v FNAME="$rel" "$AWK_PROG" "$f")"
        [ -n "$out" ] || continue
        while IFS= read -r line; do
            if allowed "$rel" "$line"; then continue; fi
            fail "$line"
        done <<EOF
$out
EOF
    done <<EOF
$(list_files "$root")
EOF
}

if [ "${1:-}" = "--self-test" ]; then
    T="$(mktemp -d)"
    trap 'rm -rf "$T"' EXIT
    mkdir -p "$T/scripts" "$T/tools" "$T/systemd" "$T/test/functional/test_framework" "$T/.github/workflows"
    # A non-git scratch tree: list_files falls back to every file under it. Guard against a parent repo claiming it.
    if git -C "$T" rev-parse --git-dir >/dev/null 2>&1; then echo "SELF-TEST FAIL: scratch dir sits inside a git tree"; exit 1; fi

    LIVE_FILES="scripts/wallet_load_guard_test.sh scripts/ci_node_startup_gate.sh scripts/four_node_local.sh
test/functional/p2p_inflight_timeout.py test/functional/test_framework/test_framework.py
.github/workflows/macos-mik-diagnostic.yml final_stress_test.sh run_stress_test.sh stress_test_3nodes.sh test-wallet-balance.sh"
    PLANTED="planted_root.sh planted.bat planted.ps1 planted_py.py restart-seed-node.sh tools/planted.sh scripts/planted.sh
test/functional/planted.py systemd/planted.service"

    copy_live() {
        local f
        for f in $LIVE_FILES; do
            [ -f "$LIVE_ROOT/$f" ] || continue
            mkdir -p "$T/$(dirname "$f")"
            cat "$LIVE_ROOT/$f" > "$T/$f"
        done
    }
    fresh() {
        local f
        copy_live
        for f in $PLANTED; do rm -f "$T/$f"; done
    }
    expect_fire() {  # <mutation name>
        FAILS=0
        scan_tree "$T" >/dev/null
        if [ "$FAILS" -eq 0 ]; then echo "SELF-TEST FAIL: '$1' was not caught"; exit 1; fi
        echo "self-test: '$1' caught ($FAILS violation(s))"
    }
    expect_clean() {  # <name>
        FAILS=0
        scan_tree "$T" >/dev/null
        if [ "$FAILS" -ne 0 ]; then echo "SELF-TEST FAIL: '$1' was flagged but is allowed"; scan_tree "$T"; exit 1; fi
        echo "self-test: '$1' accepted"
    }

    # 1. The live files this guard exists for must pass untouched, or every planted failure below proves nothing.
    fresh
    FAILS=0
    scan_tree "$T" >/dev/null
    if [ "$FAILS" -ne 0 ]; then echo "SELF-TEST FAIL: the unmodified live copies do not pass"; scan_tree "$T"; exit 1; fi

    # 2. Doctor the live files: take the flag out of the variable every wallet-guard start expands.
    fresh; sed -i 's/NOPEER="--connect=127.0.0.1:1 --no-upnp"/NOPEER="--connect=127.0.0.1:1"/' "$T/scripts/wallet_load_guard_test.sh"
    expect_fire "wallet_load_guard_test.sh NOPEER without --no-upnp"
    fresh; sed -i 's/--no-upnp//' "$T/test/functional/test_framework/test_framework.py" "$T/test/functional/p2p_inflight_timeout.py"
    expect_fire "python harness starts without --no-upnp"
    fresh; sed -i 's/--relay-only --verbose/--verbose/' "$T/.github/workflows/macos-mik-diagnostic.yml"
    expect_fire "workflow start with neither --relay-only nor --no-upnp"
    fresh; sed -i 's/^NODE_ARGS="--port=18555 --rpcport=18556 --connect=127.0.0.1:1 --relay-only --verbose"/NODE_ARGS="--port=18555 --rpcport=18556 --connect=127.0.0.1:1 --verbose"/' "$T/scripts/ci_node_startup_gate.sh"
    expect_fire "ci_node_startup_gate.sh NODE_ARGS without --relay-only or --no-upnp"
    for f in final_stress_test.sh run_stress_test.sh stress_test_3nodes.sh test-wallet-balance.sh; do
        if [ -f "$T/$f" ]; then
            fresh; sed -i 's/ --no-upnp//' "$T/$f"
            expect_fire "root script $f with --no-upnp removed"
        fi
    done

    # 3. Planted starts, one per shape.
    fresh; printf '%s\n' '#!/usr/bin/env bash' '"$NODE" --datadir="$D" --connect=127.0.0.1:1 < /dev/null > "$D/log" 2>&1' > "$T/scripts/planted.sh"
    expect_fire "planted: \$NODE --datadir with stdin from /dev/null"
    fresh; printf '%s\n' '#!/usr/bin/env bash' './dilv-node --regtest --datadir=x \' '    --port=1 --rpcport=2 &' > "$T/scripts/planted.sh"
    expect_fire "planted: backslash-continued ./dilv-node start"
    fresh; printf '%s\n' '#!/usr/bin/env bash' 'ARGS="--regtest --datadir=x"' '"$BIN" $ARGS > log 2>&1 &' > "$T/scripts/planted.sh"
    expect_fire "planted: flags held in a variable"
    fresh; printf '%s\n' 'cmd = [' '    binary,' '    "--regtest",' '    "--datadir=x",' ']' > "$T/test/functional/planted.py"
    expect_fire "planted: multi-line python argv"
    fresh; printf '%s\n' '#!/usr/bin/env bash' 'nohup ./dilithion-node --datadir=/x --mine > out.log 2>&1 &' > "$T/planted_root.sh"
    expect_fire "planted: root-level .sh (outside scripts/)"
    fresh; printf '%s\n' '#!/usr/bin/env bash' './dilithion-node --mine &' > "$T/tools/planted.sh"
    expect_fire "planted: start with NO network flag, in tools/"
    fresh; printf '%s\n' '#!/usr/bin/env bash' 'BINARY=./build/dilithion-node' '"$BINARY" --datadir=/x --mine &' > "$T/planted_root.sh"
    expect_fire "planted: variable binary \$BINARY"
    fresh; printf '%s\n' '#!/usr/bin/env bash' '$node_bin --mine > o 2>&1 &' > "$T/planted_root.sh"
    expect_fire "planted: variable binary \$node_bin, no network flag"
    fresh; printf '%s\n' '@echo off' 'start "" dilithion-node.exe --testnet --mine' > "$T/planted.bat"
    expect_fire "planted: .bat start"
    fresh; printf '%s\n' '@echo off' 'dilithion-node.exe' > "$T/planted.bat"
    expect_fire "planted: .bat start with no flags at all"
    fresh; printf '%s\n' 'Start-Process -FilePath ".\dilithion-node.exe" -ArgumentList "--testnet --mine"' > "$T/planted.ps1"
    expect_fire "planted: .ps1 Start-Process"
    fresh; printf '%s\n' '& .\dilithion-node.exe --mine' > "$T/planted.ps1"
    expect_fire "planted: .ps1 call operator, no network flag"
    fresh; printf '%s\n' 'import subprocess' 'proc = subprocess.Popen([node_path, "--mine"])' > "$T/planted_py.py"
    expect_fire "planted: python list led by node_path, no network flag"
    fresh; printf '%s\n' 'import subprocess' 'cmd = [node_path, "--datadir=x"]' 'cmd.append("--mine")' 'subprocess.Popen(cmd)' > "$T/planted_py.py"
    expect_fire "planted: python argv with flags appended elsewhere but no --no-upnp"
    fresh; printf '%s\n' '#!/usr/bin/env bash' 'ssh host "cd /x; nohup ./dilithion-node --mine &"' > "$T/tools/planted.sh"
    expect_fire "planted: start inside a quoted ssh command"

    fresh; printf '%s\n' '#!/usr/bin/env bash' './dilithion-node --relay-only --upnp --datadir=x &' > "$T/tools/planted.sh"
    expect_fire "planted: --relay-only together with --upnp (mapping turned on)"
    fresh; printf '%s\n' '#!/usr/bin/env bash' './dilithion-node --no-upnp --upnp --mine &' > "$T/tools/planted.sh"
    expect_fire "planted: --no-upnp together with --upnp"
    fresh; printf '%s\n' 'import subprocess' 'subprocess.Popen([node_path, "--relay-only", "--upnp"])' > "$T/planted_py.py"
    expect_fire "planted: python argv with --relay-only and --upnp"

    # 3b. A wrapper command that is not a node binary still fires when the node binary and a start flag are its arguments.
    fresh; printf '%s\n' '#!/usr/bin/env bash' 'launch_helper ./dilithion-node --mine &' > "$T/scripts/planted.sh"
    expect_fire "planted: non-node wrapper command with the node binary and --mine as arguments"
    fresh; printf '%s\n' '#!/usr/bin/env bash' 'STUB_X=1 launch_helper /usr/local/bin/dilithion-node --mine' > "$T/scripts/planted.sh"
    expect_fire "planted: env-assignment prefix, then a wrapper that takes the node binary and --mine as arguments"

    # 4. The allowed shapes must stay quiet.
    fresh; printf '%s\n' '#!/usr/bin/env bash' '"$NODE" --datadir="$D" --no-upnp' '"$BIN" --regtest --relay-only --datadir=x' \
        '# upnp-guard-ok: pty run answers n' '"$NODE" --datadir="$D"' 'echo "$NODE --datadir=x"' \
        'grep -n "dilithion-node --regtest" src/node/dilithion-node.cpp' '"$NODE" --help' > "$T/scripts/planted.sh"
    expect_clean "allowed shapes (--no-upnp, --relay-only, marker, echo, grep, --help)"
    fresh; printf '%s\n' '#!/usr/bin/env bash' 'nohup ./dilithion-node --datadir=/x --mine --no-upnp > out.log 2>&1 &' \
        'BINARY=./build/dilithion-node' '"$BINARY" --mine --no-upnp &' '$node_bin --mine --no-upnp &' \
        'chmod +x dilithion-node' 'cp dilithion-node /opt/x' '[ -f ./dilithion-node ] && echo present' > "$T/planted_root.sh"
    expect_clean "allowed root .sh shapes (--no-upnp, variable binaries, chmod/cp/test of the binary)"
    fresh; printf '%s\n' '@echo off' 'REM start dilithion-node.exe --mine' 'start "" dilithion-node.exe --testnet --mine --no-upnp' > "$T/planted.bat"
    expect_clean "allowed .bat (--no-upnp, REM comment)"
    fresh; printf '%s\n' 'Start-Process -FilePath ".\dilithion-node.exe" -ArgumentList "--testnet --mine --no-upnp"' '& .\dilithion-node.exe --mine --no-upnp' > "$T/planted.ps1"
    expect_clean "allowed .ps1 (--no-upnp)"
    fresh; printf '%s\n' 'import subprocess' 'cmd = [node_path, "--datadir=x"]' 'cmd.append("--no-upnp")' 'subprocess.Popen(cmd)' \
        'p2 = subprocess.Popen([node_path, "--mine", "--no-upnp"])' > "$T/planted_py.py"
    expect_clean "allowed python (--no-upnp in the list and appended)"
    fresh; printf '%s\n' '#!/usr/bin/env bash' 'nohup ./dilithion-node --mine > o 2>&1 &' > "$T/restart-seed-node.sh"
    printf '%s\n' '[Service]' 'ExecStart=/opt/dilithion/dilithion-node --mine' > "$T/systemd/planted.service"
    expect_clean "allow-listed production seed start paths (restart-seed-node.sh, systemd unit)"
    # A pgrep-stub cmdline held in an env-assignment VALUE is data, not a start: the command word is the test helper.
    # (public main's scripts/test/test_security_scan_firewall.sh:569 shape)
    fresh; printf '%s\n' '#!/usr/bin/env bash' \
        'STUB_PGREP_CMDLINE="/usr/local/bin/dilithion-node --mine" scan_e2e_running r4_clean_node.txt e_clean_default_deny.txt' \
        'STUB_PGREP_CMDLINE="/usr/local/bin/dilithion-node --public-api" \\' '    scan_e2e_running a.txt b.txt' > "$T/scripts/planted.sh"
    expect_clean "pgrep-stub cmdline in an env-assignment value (not a node start)"
    echo "self-test ok"
    exit 0
fi

ROOT="$LIVE_ROOT"
if [ "${1:-}" = "--root" ] && [ -n "${2:-}" ]; then ROOT="$2"; fi
scan_tree "$ROOT"
if [ "$FAILS" -ne 0 ]; then
    echo "check_test_node_starts_no_upnp: $FAILS node start(s) without --no-upnp (see header for the rule and the allowed shapes)"
    exit 1
fi
echo "check_test_node_starts_no_upnp: ok (every node start in the tracked tree passes --no-upnp, --relay-only, or is allow-listed)"
exit 0
