#!/usr/bin/env bash
# Repo hygiene checker for dilithion/dilithion.
#
# Run manually:    ./scripts/check-repo-hygiene.sh
# Run as a gate:   set -e ./scripts/check-repo-hygiene.sh
# In CI:           .github/workflows/repo-hygiene.yml invokes this on every PR.
#
# Prints each finding as one line. Exits 0 if clean, 1 if any blocking
# violation is found. Warnings don't fail the build; blockers do.

set -u

FAIL=0
WARN=0

note()   { echo "::notice::$*"; }
warn()   { echo "::warning::$*"; WARN=$((WARN+1)); }
block()  { echo "::error::$*";   FAIL=$((FAIL+1)); }

# ─────────────────────────────────────────────────────────────
# Review-seat name guard — body of Check 9, defined up here so it can
# also run standalone via the --check dispatch just below (which is how
# .github/workflows/repo-hygiene.yml surfaces it as its own red step).
#
# THE RULE: a PUBLIC artifact carries review VERDICTS and round
# structure — those are load-bearing and must STAY — but never which
# model sat in which review seat. The roster is our review SUPPLY CHAIN:
# publishing it tells an adversary which lenses read this code, and by
# omission which ones never did.
#
# The fix is REDACTION, never deletion, and never a change to what the
# comment asserts:
#     "extreview <model>/<model>/<model>"  ->  "the external panel"
#     "<model> HIGH, <model> MEDIUM"       ->  "seat A HIGH, seat B MEDIUM"
#     a lone model name attributing a finding -> "an external seat"
#
# The two exclusions are DATA BLOBS, not prose: src/api/wallet_html.h is
# an embedded HTML page and src/core/dilv_prefund.inc a generated address
# table. Neither carries review commentary; both false-positive the regex.
# ─────────────────────────────────────────────────────────────
SEAT_NAME_RE='\b(gpt-?[0-9.]+|kimi|deepseek|qwen[0-9]*|nemotron|grok|gemini)\b'

check_seat_names() {
  local hits
  hits=$(git grep -I -n -i -E "$SEAT_NAME_RE" -- \
           src ':!src/api/wallet_html.h' ':!src/core/dilv_prefund.inc' || true)
  [[ -z "$hits" ]] && return 0

  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    block "Review-seat model name in source: $line"
  done <<< "$hits"

  block "RULE VIOLATED — review-seat names stay OFF public artifacts (the roster is our review supply chain). Keep the VERDICT and the round structure; redact only the seat: '<model>/<model>/<model>' -> 'the external panel'; '<model> HIGH, <model> MEDIUM' -> 'seat A HIGH, seat B MEDIUM'; a lone model name -> 'an external seat'. Never delete the comment and never change what it asserts."
}

# ─────────────────────────────────────────────────────────────
# Private-governance-path guard — body of Check 10, defined up here for
# the same reason as check_seat_names: `--check private-paths` runs it
# alone as its own named step in .github/workflows/repo-hygiene.yml.
#
# THE RULE: public source may cite a document only if a reader of the
# PUBLIC tree can open it. The project's governance record — plans,
# contracts, reviews, fix reports, the decision register, mission and
# evidence directories — lives in private locations. A path into them
# resolves for nobody outside, and the names themselves map the private
# governance surface. Same supply-chain class as the seat-name rule.
#
# Two layers, because the leak comes in two shapes:
#   (a) PRIVATE_PATH_RE — locations that are private BY CONSTRUCTION:
#       the .claude/ directory, the strategy repo (by name, or its
#       00-context/ and missions/ trees), the memory store (memory/*.md,
#       feedback_/lesson_/project_*.md, the lessons-learned log), the
#       decision/findings registers, and a Windows user/tmp absolute path.
#   (b) every *.md cited under src/ must RESOLVE to a file tracked in this
#       tree (exact repo-relative path; or, for a bare name, a tracked file
#       of that basename). This catches the bare-filename form — "see
#       port_phase_N_implementation_plan.md §2" — which (a) cannot name
#       in advance.
#
# The fix is REDACTION, never deletion, and never a change to what the
# comment asserts — name the document by what it is, keep its section
# numbers, versions, AC/finding ids, round numbers and verdicts:
#     ".claude/contracts/feature_x_spec.md §3"
#         -> "the feature-X spec (internal), §3"
#     "port_phase_N_implementation_plan.md §2"
#         -> "the port's Phase N implementation plan, §2"
#     "(dilithion-strategy 00-context/DECISION_REGISTER.md)"
#         -> "(the project decision register)"
#
# Exclusions are the DATA BLOBS also excluded from Check 9 (plus
# src/api/wallet_assets.h, embedded minified JS). DANGLING_PUBLIC_MD_OK
# lists *.md references that are PUBLIC but dangling — the file was
# renamed, moved off main, or never landed. They leak nothing private;
# they are listed by name so a NEW unresolvable citation still fails.
# ─────────────────────────────────────────────────────────────
PRIVATE_PATH_RE='(\.claude/|dilithion-strategy|(^|[^A-Za-z0-9_])00-context/|(^|[^A-Za-z0-9_-])missions/[A-Za-z0-9]|(^|[^A-Za-z0-9_])memory/[A-Za-z0-9_.-]+\.md|(^|[^A-Za-z0-9_])(feedback|lesson|project)_[a-z0-9_]+\.md|lessons_learned\.md|DECISION_REGISTER|FINDINGS_REGISTER|CURRENT_STATE\.md|[A-Za-z]:[\\/](tmp|users)[\\/]|/c/users/)'
PRIVATE_PATH_EXCLUDES=(':!src/api/wallet_html.h' ':!src/api/wallet_assets.h' ':!src/core/dilv_prefund.inc')
MD_CITATION_RE='[A-Za-z0-9_.~/-]+\.md([^A-Za-z0-9_]|$)'
DANGLING_PUBLIC_MD_OK=(
  # src/node/{dilithion,dilv}-node.cpp startup-failure hint; the tracked
  # doc is docs/TROUBLESHOOTING-WINDOWS.md. A user-facing string: fixing
  # it is a code change, tracked separately.
  docs/troubleshooting.md
  # src/dfmp/dfmp.h header comment; the tracked spec is docs/specs/DFMP-V2-SPEC.md.
  docs/specs/DILITHION-FAIR-MINING-PROTOCOL-SPEC.md
  # src/test/difficulty_determinism_test.cpp; public doc moved off main in fc8ae76e.
  CRITICAL-DIFFICULTY-DETERMINISM-PLAN.md
)

check_private_paths() {
  local hits line content tok t loc rc nsrc
  local found=0
  # "Could not measure" must never read as "passed": a git grep that FAILS
  # (rc >= 2, e.g. not a work tree) prints no lines, exactly like a clean
  # tree. So require positive proof the scan had something to scan, and
  # treat any grep error as a violation.
  nsrc=$(git ls-files -- src 2>/dev/null | wc -l)
  if [[ "$nsrc" -eq 0 ]]; then
    block "private-paths check could not see any tracked file under src/ — refusing to report clean"
    return 0
  fi
  hits=$(git grep -I -n -i -E "$PRIVATE_PATH_RE" -- src "${PRIVATE_PATH_EXCLUDES[@]}"); rc=$?
  if [[ "$rc" -gt 1 ]]; then
    block "private-paths check: git grep failed (rc=$rc) — refusing to report clean"
    return 0
  fi
  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    block "Private governance path in public source: $line"
    found=1
  done <<< "$hits"

  local -A okpath=() okbase=()
  while IFS= read -r t; do
    [[ -z "$t" ]] && continue
    okpath["$t"]=1
    okbase["${t##*/}"]=1
  done < <(git ls-files '*.md')
  for t in "${DANGLING_PUBLIC_MD_OK[@]}"; do okpath["$t"]=1; okbase["$t"]=1; done

  hits=$(git grep -I -n -E "$MD_CITATION_RE" -- src "${PRIVATE_PATH_EXCLUDES[@]}"); rc=$?
  if [[ "$rc" -gt 1 ]]; then
    block "private-paths check: git grep for *.md citations failed (rc=$rc) — refusing to report clean"
    return 0
  fi
  if [[ -z "$hits" ]]; then
    # src/ cites tracked docs (docs/contracts/..., docs/*.md); ZERO *.md
    # citations means the scan did not run, not that src/ is clean.
    block "private-paths check found NO *.md citation at all under src/ — the scan did not run as intended"
    return 0
  fi
  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    loc=$(cut -d: -f1-2 <<< "$line")
    content=${line#*:}
    content=${content#*:}
    while IFS= read -r tok; do
      [[ -z "$tok" ]] && continue
      t=${tok#./}
      if [[ "$t" == */* ]]; then
        [[ -n "${okpath[$t]:-}" ]] && continue
      else
        [[ -n "${okbase[$t]:-}" ]] && continue
      fi
      block "Cited document is not in the public tree: '$t' at $loc"
      found=1
    done < <(grep -oE "$MD_CITATION_RE" <<< "$content" | sed -E 's/[^A-Za-z0-9_]$//')
  done <<< "$hits"

  [[ "$found" -eq 0 ]] && return 0
  block "RULE VIOLATED — public source cites a private document. Keep what the comment ASSERTS (section numbers, versions, AC/finding ids, round numbers, verdicts); redact only the path: '.claude/contracts/feature_x_spec.md §3' -> 'the feature-X spec (internal), §3'; 'port_phase_N_implementation_plan.md §2' -> \"the port's Phase N implementation plan, §2\". If the cited *.md is PUBLIC but dangling, fix the reference or add it to DANGLING_PUBLIC_MD_OK with its reason."
}

# Standalone dispatch: run ONE check and exit, so CI can give it its own
# named step. Usage: ./scripts/check-repo-hygiene.sh --check seat-names
#                    ./scripts/check-repo-hygiene.sh --check private-paths
if [[ "${1:-}" == "--check" ]]; then
  case "${2:-}" in
    seat-names)
      echo "Checking for review-seat model names under src/ …"
      check_seat_names
      if [[ "$FAIL" -gt 0 ]]; then
        echo ""
        echo "❌ Review-seat model names found under src/ — see the errors above."
        exit 1
      fi
      echo "✅ No review-seat model names under src/."
      exit 0
      ;;
    private-paths)
      echo "Checking for private governance paths under src/ …"
      check_private_paths
      if [[ "$FAIL" -gt 0 ]]; then
        echo ""
        echo "❌ Private governance paths found under src/ — see the errors above."
        exit 1
      fi
      echo "✅ No private governance paths under src/."
      exit 0
      ;;
    *)
      echo "unknown check: '${2:-}' (known checks: seat-names, private-paths)" >&2
      exit 2
      ;;
  esac
fi

# ─────────────────────────────────────────────────────────────
# Allowed files at repo root.
# Keep this sorted. Before adding an entry, ask: does this truly
# belong at the top level, or could it live in a subdirectory?
# See the project's repo-structure policy (internal) for the rationale.
# ─────────────────────────────────────────────────────────────
ALLOWED_ROOT_FILES=(
  # Standard OSS
  AUTHORS
  CHANGELOG.md
  CODE_OF_CONDUCT.md
  CONTRIBUTING.md
  LICENSE
  README.md
  SECURITY.md
  TEAM.md

  # Config / lint / build
  .clang-format
  .clang-tidy
  .cppcheck-suppressions.txt
  .editorconfig
  .gitattributes
  .gitignore
  .gitmodules
  Doxyfile
  Makefile
  Dockerfile
  Dockerfile.fuzzer
  codecov.yml
  dilithion.conf.example
  rpc_permissions.json.example

  # Release packaging scripts
  build-release.sh
  convert-whitepaper.sh
  create-github-release.sh
  create-linux-installer-secure.sh
  create-linux-installer.sh
  create-macos-installer-secure.sh
  create-macos-installer.sh
  create-windows-sfx.bat
  package-bootstrap.sh
  package-dilv-linux-release.sh
  package-dilv-macos-release.sh
  package-dilv-windows-release-github.sh
  package-linux-release.sh
  package-macos-release.sh
  package-windows-release-github.sh
  package-windows-release.bat

  # Release-package contents (shipped in tarballs)
  README-DILV-LINUX.txt
  README-DILV-MAC.txt
  README-DILV-WINDOWS.txt
  README-LINUX.txt
  README-MAC.txt
  README-WINDOWS.txt
  SETUP-AND-START.bat
  SETUP-DILV.bat
  START-DILV-MINER-GUI.bat
  START-DILV-MINING.bat
  START-MINER-GUI.bat
  START-MINING.bat
  build-randomx.bat
  dilithion-wallet
  dilithion-wallet.bat
  dilv-wallet.bat
  setup-and-start.sh
  setup-dilv.sh
  start-dilv-miner-gui.sh
  start-dilv-mining.sh
  start-miner-gui.sh
  start-mining.sh

  # Seed-node ops (relay-only variants — LDN/SGP/SYD. NYC uses its own
  # top-level /root/run-*-seed.sh which omits --relay-only for bridge)
  restart-seed-node.sh
  run-dil-seed-relayonly.sh
  run-dilv-seed-relayonly.sh

  # Runtime data (read by node code)
  datacenter-asns.txt

  # Historical references (kept for now)
  BITCOIN-ANALYSIS-README.txt
  MANIFEST.txt

  # Whitepaper (canonical)
  Dilithion-Whitepaper-v1.0.pdf
)

# ─────────────────────────────────────────────────────────────
# Legacy allow-list.
#
# Files known to be at root as of the April 2026 hygiene pass,
# that we know are cruft but haven't scheduled for removal yet.
# New PRs should not add anything to this list — it only exists
# so the hygiene CI can activate today without blocking every PR.
#
# Remove entries from here as you clean them up in dedicated PRs.
# When this list is empty, delete it entirely.
# ─────────────────────────────────────────────────────────────
LEGACY_ALLOWED=(
  # Stray images / screenshots (removal proposed in PR-E #16)
  "4.png"
  "amber.png"
  "Screenshot 2025-10-31 194715.png"
  "Screenshot 2025-10-31 194832.png"
  "Screenshot 2025-10-31 194848.png"
  "Screenshot 2025-10-31 194903.png"

  # HTML at root (removal proposed in PR-E #16)
  "DILITHION-COMPREHENSIVE-TECHNICAL-DOCUMENTATION.html"
  "WHITEPAPER.html"
  "wallet_test.html"

  # PDF documentation duplicates (authoritative copy lives in website/)
  "Dilithion - Comprehensive Technical Documentation.pdf"

  # One-off scripts awaiting future cleanup
  "build.sh"
  "check-wallet-balance.cpp"
  "convert-to-pdf.py"
  "create_favicon.py"
  "demo_wallet_interface.py"
  "demo_wallet_simple.py"
  "final_stress_test.sh"
  "git-push-safe.sh"
  "monitor-wallets.sh"
  "monitor_test.sh"
  "quick_snapshot.py"
  "run_all_tests.sh"
  "run_smoke_tests.sh"
  "run_stress_test.sh"
  "stress_test_3nodes.sh"
  "test-security-fixes.sh"
  "test-wallet-balance.sh"
  "test-wallet-security.sh"
  "test_htlc.py"
  "test_passphrase_validator.cpp"
  "test_runner.sh"
  "testnet_live_monitoring.sh"

  # Monitoring configs that belong in monitoring/
  "grafana-alerts.json"
  "grafana-dashboard.json"

  # Mystery paths to investigate
  "Dilithion"
  "cmd_line"
)

# Check whether a path is in the main allow-list.
is_allowed() {
  local needle=$1
  for allowed in "${ALLOWED_ROOT_FILES[@]}"; do
    [[ "$needle" == "$allowed" ]] && return 0
  done
  return 1
}

# Check whether a path is on the legacy grandfathered list.
is_legacy() {
  local needle=$1
  for allowed in "${LEGACY_ALLOWED[@]}"; do
    [[ "$needle" == "$allowed" ]] && return 0
  done
  return 1
}

# ─────────────────────────────────────────────────────────────
# Check 1 — root-level whitelist
# ─────────────────────────────────────────────────────────────
echo ""
echo "[1/10] Checking root-level whitelist …"

while IFS= read -r path; do
  [[ -z "$path" ]] && continue
  if is_allowed "$path"; then
    continue
  fi
  if is_legacy "$path"; then
    warn "Root-level file on legacy cruft list (schedule for removal): $path"
    continue
  fi
  block "Root-level file not in whitelist: $path"
  echo "      → if this file is legitimate, add it to ALLOWED_ROOT_FILES in scripts/check-repo-hygiene.sh"
  echo "      → otherwise, move it to a subdirectory (see docs/BUILDING.md)"
done < <(git ls-tree HEAD | awk -F'\t' '{ split($1, cols, " "); if (cols[2]=="blob") print $2 }')

# ─────────────────────────────────────────────────────────────
# Check 2 — binary/build outputs at root
# ─────────────────────────────────────────────────────────────
echo ""
echo "[2/10] Checking for binary/build outputs at root …"

while IFS= read -r path; do
  [[ -z "$path" ]] && continue
  case "$path" in
    *.dll|*.so|*.dylib|*.a|*.o|*.exe|*.app|*.dmg|*.iso|*.msi|*.pdb)
      block "Build artifact at repo root: $path" ;;
    *.tar.gz|*.tar.bz2|*.tar.xz|*.tgz|*.zip|*.7z|*.rar|*.run|*.sha256)
      block "Release artifact at repo root (ship via GitHub Releases): $path" ;;
  esac
done < <(git ls-tree HEAD | awk -F'\t' '{ split($1, cols, " "); if (cols[2]=="blob") print $2 }')

# ─────────────────────────────────────────────────────────────
# Check 3 — coverage output at root
# ─────────────────────────────────────────────────────────────
echo ""
echo "[3/10] Checking for LCOV coverage reports at root …"

# LCOV often creates directories at root named after src/ subdirs.
# Any of these at root with .html inside = coverage, not source.
for fake in consensus core crypto primitives util; do
  if git ls-tree HEAD | awk -F'\t' -v d="$fake" '{ split($1, c, " "); if (c[2]=="tree" && $2==d) print }' | grep -q .; then
    block "Directory /$fake/ at repo root looks like LCOV coverage output"
    echo "      → real source code lives in src/$fake/, not /$fake/"
  fi
done

# Known LCOV files
for badfile in index.html index-sort-f.html index-sort-l.html index-detail.html index-detail-sort-f.html index-detail-sort-l.html coverage.info coverage_filtered.info; do
  if git ls-tree HEAD | awk -F'\t' -v f="$badfile" '{ split($1, c, " "); if (c[2]=="blob" && $2==f) print }' | grep -q .; then
    block "LCOV coverage file at root: $badfile"
  fi
done

# ─────────────────────────────────────────────────────────────
# Check 4 — dated / session-artifact filenames
# ─────────────────────────────────────────────────────────────
echo ""
echo "[4/10] Checking for dated session-artifact filenames …"

# Pattern: filename contains YYYY-MM-DD somewhere
while IFS= read -r path; do
  [[ -z "$path" ]] && continue
  # Skip the legacy pre-v3 changelog archive — expected to have a date
  [[ "$path" == "docs/CHANGELOG-LEGACY.md" ]] && continue
  # Skip intentionally dated configs inside docs/archive or docs/archive-like areas (none on main)
  if [[ "$path" =~ [0-9]{4}-[0-9]{2}-[0-9]{2} ]]; then
    warn "File name contains a date (likely session artifact): $path"
  fi
done < <(git ls-tree -r HEAD | awk '$2=="blob" {print $4}')

# Session-artifact keywords at root only
while IFS= read -r path; do
  [[ -z "$path" ]] && continue
  case "$path" in
    *SESSION*|*HANDOFF*|*-COMPLETE*|*-FINAL*|*STATUS.md|*PROGRESS.md|*READINESS*|*CHECKLIST*)
      block "Session-artifact filename at root: $path" ;;
  esac
done < <(git ls-tree HEAD | awk -F'\t' '{ split($1, cols, " "); if (cols[2]=="blob") print $2 }')

# ─────────────────────────────────────────────────────────────
# Check 5 — Windows path-escape / unicode bugs
# ─────────────────────────────────────────────────────────────
echo ""
echo "[5/10] Checking for Windows path-escape / unicode-garbage paths …"

while IFS= read -r path; do
  [[ -z "$path" ]] && continue
  if [[ "$path" == "nul" ]] || \
     [[ "$path" =~ ^Userswill ]] || \
     [[ "$path" =~ ^C.Users ]] || \
     [[ "$path" =~ [^[:print:]/] ]]; then
    block "Windows path-escape / non-printable filename: $(printf %q "$path")"
  fi
done < <(git ls-files)

# ─────────────────────────────────────────────────────────────
# Check 6 — private content
# ─────────────────────────────────────────────────────────────
echo ""
echo "[6/10] Checking for private / AI-assistant content …"

if git ls-tree -r HEAD -- .claude 2>/dev/null | grep -q .; then
  block "Private .claude/ directory is tracked — remove with 'git rm --cached -r .claude/'"
fi
if git ls-tree HEAD -- CLAUDE.md 2>/dev/null | grep -q .; then
  block "CLAUDE.md is tracked — this file contains private dev instructions"
fi
if git ls-tree HEAD -- PLAN.md 2>/dev/null | grep -q .; then
  warn "PLAN.md at root — usually a session artifact, consider moving to docs/planning/"
fi

# ─────────────────────────────────────────────────────────────
# Check 7 — line endings: index must match .gitattributes
# ─────────────────────────────────────────────────────────────
echo ""
echo "[7/10] Checking index line endings against .gitattributes …"

# `git ls-files --eol` prints:  i/<eol>  w/<eol>  attr/text [eol=...]  <path>
# A blocking violation is when the INDEX has CRLF for a file that
# .gitattributes mandates as LF. The working-tree column is irrelevant
# to CI — git normalizes at commit time, so a Windows dev with CRLF on
# disk is fine as long as their commits land as LF in the index.
#
# Fix locally with:  git add --renormalize <path> && git commit
while IFS= read -r path; do
  [[ -z "$path" ]] && continue
  block "Index has CRLF but .gitattributes mandates LF: $path"
done < <(git ls-files --eol | grep '^i/crlf' | grep -F 'eol=lf' | sed 's/.*\t//')

# ─────────────────────────────────────────────────────────────
# Check 8 — merge-conflict / editor leftover files (*.orig, *.rej)
# ─────────────────────────────────────────────────────────────
echo ""
echo "[8/10] Checking for merge-conflict / editor leftover files …"

# *.orig and *.rej are produced by git merge/rebase conflicts and by
# patch(1). They are never source — a tracked one is always a leftover.
# (Caught early by the *.orig / *.rej .gitignore patterns; this is the
#  CI backstop for anything force-added or committed before that landed.)
while IFS= read -r path; do
  [[ -z "$path" ]] && continue
  block "Merge-conflict / editor leftover tracked in repo: $path (delete it — it's a git/patch artifact, not source)"
done < <(git ls-files '*.orig' '*.rej')

# ─────────────────────────────────────────────────────────────
# Check 9 — review-seat model names under src/
#
# See the rule and the redaction recipe at the top of this file, beside
# check_seat_names(). This is PREVENTION, not recall: git history still
# contains every name ever committed, so the guard exists to stop the
# NEXT one landing, not to unpublish the last one.
# ─────────────────────────────────────────────────────────────
echo ""
echo "[9/10] Checking for review-seat model names under src/ …"

check_seat_names

# ─────────────────────────────────────────────────────────────
# Check 10 — private governance paths under src/
#
# See the rule, the two layers and the redaction recipe at the top of this
# file, beside check_private_paths(). Prevention, not recall, exactly as
# Check 9: git history keeps every path ever committed.
# ─────────────────────────────────────────────────────────────
echo ""
echo "[10/10] Checking for private governance paths under src/ …"

check_private_paths

# ─────────────────────────────────────────────────────────────
# Summary
# ─────────────────────────────────────────────────────────────
echo ""
echo "═══════════════════════════════════════"
echo "  Repo hygiene check complete"
echo "═══════════════════════════════════════"
echo "  Blocking violations: $FAIL"
echo "  Warnings:           $WARN"
echo ""

if [[ "$FAIL" -gt 0 ]]; then
  echo "❌ Fix blocking violations before merging."
  echo ""
  echo "   If you believe a violation is a false positive, either:"
  echo "   (a) add the file to ALLOWED_ROOT_FILES in this script and explain why"
  echo "       in the PR description, or"
  echo "   (b) move the file to a subdirectory."
  exit 1
fi

if [[ "$WARN" -gt 0 ]]; then
  echo "⚠️  Warnings only — PR can merge, but please consider."
fi

echo "✅ Repo hygiene passed."
exit 0
