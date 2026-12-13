#!/usr/bin/env bash
# Verify a downloaded Dilithion release folder: scripts/ci/verify_release.sh <dir> <tag>
#
# The release command and any user run this on the folder the release job produced (artifact `release-<tag>`) or on the
# assets downloaded from the GitHub Release (`gh release download <tag> -D <dir>`). Fails closed, one PASS/FAIL line per file.
#
# The folder must hold EXACTLY the eight public assets for the tag plus SHA256SUMS.txt:
#     dilithion-<tag>-mainnet-linux-x64.tar.gz     dilv-<tag>-mainnet-linux-x64.tar.gz
#     dilithion-<tag>-mainnet-windows-x64.zip      dilv-<tag>-mainnet-windows-x64.zip
#     dilithion-<tag>-mainnet-macos-x64.tar.gz     dilv-<tag>-mainnet-macos-x64.tar.gz
#     dilithion-<tag>-mainnet-macos-arm64.tar.gz   dilv-<tag>-mainnet-macos-arm64.tar.gz
# The names come from the tag, exactly (v4.6.0 does not accept v4.6.0.1 or v4.6.0-rc1 names). Any other file FAILs, and that
# includes a `SHA256SUMS-*.txt` per-job list: the build jobs no longer put one on the Release, so a stray one is a planted file
# (review R2 L-6). LEGACY_JOB_SUMS=1 skips them with a printed note, for a folder downloaded from an older release.
#   1. SHA256SUMS.txt exists, every line is `<64 hex>  <name>` or `<64 hex> *<name>` (GNU's binary marker, which MSYS2's
#      sha256sum writes), and it lists exactly the eight assets, no more, no fewer;
#   2. `sha256sum --strict -c SHA256SUMS.txt` passes for every listed file;
#   3. `gh attestation verify <file> --repo <ATTEST_REPO> --signer-workflow <ATTEST_REPO>/.github/workflows/<the asset's
#      build workflow> --source-ref <SOURCE_REF> --deny-self-hosted-runners` passes for every asset, and the same with
#      release-assemble.yml and SUMS_SOURCE_REF for SHA256SUMS.txt. The repository is pinned with --repo and NEVER --owner
#      (gh refuses the two together). Needs the GitHub CLI, signed in (`gh auth login`).
# THE RELEASE COMMAND must upload SHA256SUMS.txt to the GitHub Release (the build jobs no longer put one there) and must run
# this script on a fresh `gh release download` of the draft before publishing it; that is the check that the Release holds
# the bytes the assembler attested.
#
# Env (all optional):
#   ATTEST_REPO       owner/repo that built and attested the files. Default dilithion/dilithion (the public repo).
#                     A private rehearsal passes its own repo, e.g. dilithion/dilithion-private.
#   SOURCE_DIGEST     optional, 40 lowercase hex: the commit the six builds ran from. The release command passes the tag's commit,
#                     resolved through the API. Each of the eight assets then also needs `--source-digest <it>`, and the RESULT line
#                     prints it. Without it the commit is not pinned and the RESULT line says so (review R2 L-2).
#   SUMS_SOURCE_DIGEST  optional, same form: the commit release-assemble.yml ran from (public main's head), pinned on
#                     SHA256SUMS.txt only. It is not the tag's commit, so SOURCE_DIGEST is never applied to the sums file.
#   LEGACY_JOB_SUMS   set to 1 to skip, not fail, per-job SHA256SUMS-*.txt files.
#   SOURCE_REF        git ref the six builds ran from. Default refs/tags/<tag>. A rehearsal dispatch passes its branch ref,
#                     e.g. refs/heads/ci/rp-pipeline.
#   SUMS_SOURCE_REF   git ref release-assemble.yml ran from. Default refs/heads/main.
#   GH_BIN            the gh command line (default gh; the offline tests use a stub).
#
# The tag grammar is not in this file: scripts/ci/release_tags.cfg owns it (shared with assemble_release.py). A rehearsal tag
# is accepted only when ATTEST_REPO is not the public repo, and refused for the public repo.
#
# Portability (L3): needs bash 4.4 or later (associative arrays, empty-array expansion under `set -u`) and GNU coreutils
# (`sha256sum --strict`). It is NOT portable to stock macOS (bash 3.2, no GNU sha256sum): on a Mac install both
# (`brew install bash coreutils`) and run it with that bash, or use Linux, Windows Git Bash or WSL. It checks the bash
# version first and says so rather than failing half way.
set -euo pipefail
export LC_ALL=C

if [ "${BASH_VERSINFO[0]}" -lt 4 ] || { [ "${BASH_VERSINFO[0]}" -eq 4 ] && [ "${BASH_VERSINFO[1]}" -lt 4 ]; }; then
  echo "FAIL this script needs bash 4.4 or later (this is bash ${BASH_VERSION}); on macOS: brew install bash coreutils" >&2
  exit 2
fi
if [ "$#" -ne 2 ]; then
  echo "usage: verify_release.sh <release dir> <tag, e.g. v4.6.0>" >&2
  exit 2
fi
DIR=$1
TAG=$2
read -r -a GH <<<"${GH_BIN:-gh}"
ATTEST_REPO=${ATTEST_REPO:-dilithion/dilithion}
SOURCE_REF_SET=${SOURCE_REF:+1}
SUMS_SOURCE_REF_SET=${SUMS_SOURCE_REF:+1}
SOURCE_REF=${SOURCE_REF:-refs/tags/$TAG}
SUMS_SOURCE_REF=${SUMS_SOURCE_REF:-refs/heads/main}
SOURCE_DIGEST=${SOURCE_DIGEST:-}
SUMS_SOURCE_DIGEST=${SUMS_SOURCE_DIGEST:-}
LEGACY_JOB_SUMS=${LEGACY_JOB_SUMS:-0}
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)

fails=0
fail() { echo "FAIL $*"; fails=$((fails + 1)); }

SAFE='^[A-Za-z0-9][A-Za-z0-9._+-]*$'
JOBSUMS='^SHA256SUMS-[A-Za-z0-9][A-Za-z0-9._+-]*\.txt$'
DIGESTRE='^[0-9a-f]{40}$'
REPORE='^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$'
REFRE='^refs/[A-Za-z0-9._/+-]+$'

# --- the tag grammar, from the one file that owns it
PUBLIC_REPO="" RELEASE_TAG_RE="" REHEARSAL_TAG_RE=""
if [ ! -f "$HERE/release_tags.cfg" ]; then
  echo "FAIL $HERE/release_tags.cfg is missing (it owns the tag grammar)" >&2
  exit 1
fi
while IFS= read -r line || [ -n "$line" ]; do
  line=${line%$'\r'}                                  # R3 L-6: tolerate a CRLF copy of the cfg
  case $line in '' | '#'*) continue ;; esac
  case ${line%%=*} in
    PUBLIC_REPO) PUBLIC_REPO=${line#*=} ;;
    RELEASE_TAG_RE) RELEASE_TAG_RE=${line#*=} ;;
    REHEARSAL_TAG_RE) REHEARSAL_TAG_RE=${line#*=} ;;
  esac
done <"$HERE/release_tags.cfg"
if [ -z "$PUBLIC_REPO" ] || [ -z "$RELEASE_TAG_RE" ] || [ -z "$REHEARSAL_TAG_RE" ]; then
  echo "FAIL $HERE/release_tags.cfg is incomplete (needs PUBLIC_REPO, RELEASE_TAG_RE, REHEARSAL_TAG_RE)" >&2
  exit 1
fi

if ! [[ $ATTEST_REPO =~ $REPORE ]]; then
  echo "FAIL ATTEST_REPO '$ATTEST_REPO' is not owner/repo" >&2
  exit 1
fi
if [[ $TAG == *$'\n'* ]]; then
  echo "FAIL tag '$TAG' is not of the form vX.Y.Z[-suffix]" >&2
  exit 1
elif [[ $TAG =~ $RELEASE_TAG_RE ]]; then
  :
elif [[ $TAG =~ $REHEARSAL_TAG_RE ]]; then
  if [ "${ATTEST_REPO,,}" = "${PUBLIC_REPO,,}" ]; then
    echo "FAIL tag '$TAG' is a rehearsal tag, accepted only for a rehearsal (ATTEST_REPO other than $PUBLIC_REPO); ATTEST_REPO is $ATTEST_REPO" >&2
    exit 1
  fi
  # R3 M-1: a rehearsal is dispatched from a branch, so the defaults (refs/tags/<tag>, refs/heads/main) can never be right
  if [ -z "$SOURCE_REF_SET" ] || [ -z "$SUMS_SOURCE_REF_SET" ]; then
    echo "FAIL tag '$TAG' is a rehearsal tag: set both SOURCE_REF and SUMS_SOURCE_REF to the ref the rehearsal was dispatched from (the defaults cannot be right), e.g. SOURCE_REF=refs/heads/release/v460-public-squash-r2 SUMS_SOURCE_REF=refs/heads/release/v460-public-squash-r2" >&2
    exit 2
  fi
else
  echo "FAIL tag '$TAG' is not of the form vX.Y.Z[-suffix] (or a rehearsal tag); see release_tags.cfg" >&2
  exit 1
fi
for d in "SOURCE_DIGEST=$SOURCE_DIGEST" "SUMS_SOURCE_DIGEST=$SUMS_SOURCE_DIGEST"; do
  if [ -n "${d#*=}" ] && ! [[ ${d#*=} =~ $DIGESTRE ]]; then
    echo "FAIL ${d%%=*} '${d#*=}' is not 40 lowercase hex characters" >&2
    exit 1
  fi
done
asset_digest=()
if [ -n "$SOURCE_DIGEST" ]; then asset_digest=(--source-digest "$SOURCE_DIGEST"); fi
sums_digest=()
if [ -n "$SUMS_SOURCE_DIGEST" ]; then sums_digest=(--source-digest "$SUMS_SOURCE_DIGEST"); fi
for r in "$SOURCE_REF" "$SUMS_SOURCE_REF"; do
  if ! [[ $r =~ $REFRE ]]; then
    echo "FAIL SOURCE_REF / SUMS_SOURCE_REF '$r' is not a git ref (refs/...)" >&2
    exit 1
  fi
done
if [ ! -d "$DIR" ]; then
  echo "FAIL $DIR is not a directory" >&2
  exit 1
fi
cd -- "$DIR"
if [ ! -f SHA256SUMS.txt ] || [ -L SHA256SUMS.txt ]; then
  echo "FAIL SHA256SUMS.txt is missing (or is a link)" >&2
  exit 1
fi

# --- the expected asset set, computed from the tag: name -> the workflow that builds and attests it.
# Workflow files and the macOS arches (matrix `arch: x64` and `arch: arm64`): .github/workflows/build-macos.yml and
# build-dilv-macos.yml, lines 28-33 of each. Keep in step with MACOS_ARCHES in assemble_release.py.
declare -A want=()
for chain in dilithion dilv; do
  infix=""
  if [ "$chain" = dilv ]; then infix="dilv-"; fi
  want["$chain-$TAG-mainnet-linux-x64.tar.gz"]="build-${infix}linux.yml"
  want["$chain-$TAG-mainnet-windows-x64.zip"]="build-${infix}windows.yml"
  for arch in x64 arm64; do
    want["$chain-$TAG-mainnet-macos-$arch.tar.gz"]="build-${infix}macos.yml"
  done
done
mapfile -t want_sorted < <(printf '%s\n' "${!want[@]}" | sort)

# --- the files in the folder: the eight assets and SHA256SUMS.txt; per-job sums are skipped; anything else fails
shopt -s dotglob nullglob
declare -A present=()
for f in *; do
  if ! [[ $f =~ $SAFE ]]; then
    fail "unsafe file name in the release folder: $(printf '%q' "$f")"
    continue
  fi
  if [ -L "$f" ] || [ ! -f "$f" ]; then
    fail "$f is not a regular file"
    continue
  fi
  if [ "$f" = "SHA256SUMS.txt" ]; then continue; fi
  if [[ $f =~ $JOBSUMS ]]; then
    if [ "$LEGACY_JOB_SUMS" = 1 ]; then
      echo "SKIP $f (a per-job checksum list, not part of the release; the merged SHA256SUMS.txt is what counts)"
    else
      fail "per-job checksum list $f is on the release (the build jobs no longer upload one; LEGACY_JOB_SUMS=1 skips it)"
    fi
    continue
  fi
  if [ -n "${want[$f]:-}" ]; then
    present["$f"]=1
  else
    fail "unexpected file $f (the folder must hold exactly the eight $TAG assets and SHA256SUMS.txt)"
  fi
done
shopt -u dotglob nullglob
for f in "${want_sorted[@]}"; do
  [ -n "${present[$f]:-}" ] || fail "missing asset $f"
done
if [ "${#present[@]}" -ne 8 ]; then
  fail "found ${#present[@]} of the 8 expected assets"
fi

# --- the sums file: strict format, and it must list exactly the eight names
declare -A listed=()
lineno=0
while IFS= read -r line || [ -n "$line" ]; do
  lineno=$((lineno + 1))
  line=${line%$'\r'}
  if [[ $line =~ ^[0-9a-fA-F]{64}\ [\ \*]([A-Za-z0-9][A-Za-z0-9._+-]*)$ ]]; then
    if [ -n "${listed[${BASH_REMATCH[1]}]:-}" ]; then
      fail "SHA256SUMS.txt lists ${BASH_REMATCH[1]} twice (line $lineno)"
    fi
    listed["${BASH_REMATCH[1]}"]=1
  else
    fail "malformed line $lineno in SHA256SUMS.txt"
  fi
done <SHA256SUMS.txt
for f in "${want_sorted[@]}"; do
  [ -n "${listed[$f]:-}" ] || fail "asset $f is not listed in SHA256SUMS.txt"
done
for f in "${!listed[@]}"; do
  [ -n "${want[$f]:-}" ] || fail "SHA256SUMS.txt lists $f, which is not one of the eight $TAG assets"
done

# --- the hashes
sums_out=$(mktemp)
att_out=$(mktemp)
trap 'rm -f "$sums_out" "$att_out"' EXIT
sums_rc=0
sha256sum --strict -c SHA256SUMS.txt >"$sums_out" 2>&1 || sums_rc=$?
for f in "${want_sorted[@]}"; do
  [ -n "${present[$f]:-}" ] || continue
  if grep -Fxq -- "$f: OK" "$sums_out"; then
    echo "PASS sha256 $f"
  else
    fail "sha256 $f"
  fi
done
if [ "$sums_rc" -ne 0 ]; then
  fail "sha256sum --strict -c SHA256SUMS.txt exited $sums_rc"
  cat "$sums_out" >&2
fi

# --- the attestations: this repository, the asset's own build workflow, this ref, no self-hosted runner
for f in "${want_sorted[@]}"; do
  [ -n "${present[$f]:-}" ] || continue
  if "${GH[@]}" attestation verify "./$f" --repo "$ATTEST_REPO" \
      --signer-workflow "$ATTEST_REPO/.github/workflows/${want[$f]}" \
      --source-ref "$SOURCE_REF" "${asset_digest[@]}" --deny-self-hosted-runners >"$att_out" 2>&1; then
    echo "PASS attestation $f"
  else
    fail "attestation $f"
    cat "$att_out" >&2
  fi
done
if "${GH[@]}" attestation verify ./SHA256SUMS.txt --repo "$ATTEST_REPO" \
    --signer-workflow "$ATTEST_REPO/.github/workflows/release-assemble.yml" \
    --source-ref "$SUMS_SOURCE_REF" "${sums_digest[@]}" --deny-self-hosted-runners >"$att_out" 2>&1; then
  echo "PASS attestation SHA256SUMS.txt"
else
  fail "attestation SHA256SUMS.txt"
  cat "$att_out" >&2
fi

if [ "$fails" -eq 0 ] && [ "${#present[@]}" -eq 8 ]; then
  if [ -n "$SOURCE_DIGEST" ]; then commit_note="commit $SOURCE_DIGEST"; else commit_note="commit not pinned"; fi
  echo "RESULT: PASS (${#present[@]} assets + SHA256SUMS.txt, tag $TAG, $commit_note)"
  exit 0
fi
echo "RESULT: FAIL ($fails problem(s); ${#present[@]} assets)"
exit 1
