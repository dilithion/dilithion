#!/usr/bin/env bash
# ==============================================================================
# check_embedded_wallet_headers.sh -- the generated C++ headers that carry the
# node-served wallet and miner pages must match the sources they are generated from.
# ==============================================================================
#
# The node serves its wallet page from compiled-in copies of website/ files:
#   src/api/wallet_html.h, src/api/miner_html.h   <- scripts/gen-embedded-html.sh
#   src/api/wallet_assets.h                        <- scripts/gen-embedded-assets.sh
# Editing a website/ source and skipping the generator ships a node whose wallet
# differs from the reviewed page. Nothing compared them until now.
#
# HOW: copy the generators and their inputs (website/, scripts/gen-embedded-*.sh)
# into a scratch tree under build/, run both generators THERE (they write relative to
# their own location), and byte-compare each regenerated header with the one in the
# repo. The repo tree is never written to.
#
# FIX when it fails:  bash scripts/gen-embedded-html.sh && bash scripts/gen-embedded-assets.sh
#
# Self-test: scripts/check_embedded_wallet_headers.sh --self-test

set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

HEADERS="src/api/wallet_html.h src/api/miner_html.h src/api/wallet_assets.h"

# check_tree <tree-root> <scratch-parent>: compare headers of <tree-root> with a
# regeneration from its own sources. Prints failures; returns 0 ok, 1 stale, 2 error.
check_tree() {
    local tree="$1" parent="$2" scratch fails=0 h
    mkdir -p "$parent" || return 2
    scratch="$(mktemp -d "$parent/embedded-headers.XXXXXX")" || return 2

    mkdir -p "$scratch/scripts" "$scratch/src/api" || return 2
    cp "$tree/scripts/gen-embedded-html.sh" "$tree/scripts/gen-embedded-assets.sh" "$scratch/scripts/" || { rm -rf "$scratch"; return 2; }
    cp -r "$tree/website" "$scratch/website" || { rm -rf "$scratch"; return 2; }

    if ! bash "$scratch/scripts/gen-embedded-html.sh" >"$scratch/gen-html.log" 2>&1; then
        echo "  ERROR: gen-embedded-html.sh failed in the scratch tree:"; sed 's/^/    /' "$scratch/gen-html.log"
        rm -rf "$scratch"; return 2
    fi
    if ! bash "$scratch/scripts/gen-embedded-assets.sh" >"$scratch/gen-assets.log" 2>&1; then
        echo "  ERROR: gen-embedded-assets.sh failed in the scratch tree:"; sed 's/^/    /' "$scratch/gen-assets.log"
        rm -rf "$scratch"; return 2
    fi

    for h in $HEADERS; do
        if [ ! -f "$tree/$h" ]; then
            echo "  MISSING $h"; fails=1
        elif [ ! -f "$scratch/$h" ]; then
            echo "  generator did not produce $h"; fails=1
        elif [ "$(sha256sum < "$tree/$h")" != "$(sha256sum < "$scratch/$h")" ]; then   # no cmp/diff in MSYS2
            echo "  STALE   $h differs from what its generator now produces"; fails=1
        fi
    done
    rm -rf "$scratch"
    return $fails
}

SCRATCH_PARENT="$ROOT/build/embedded-header-guard"

if [ "${1:-}" = "--self-test" ]; then
    mkdir -p "$ROOT/build" && fx="$(mktemp -d "$ROOT/build/embhdr-fx.XXXXXX")" || exit 2
    trap 'rm -rf "$fx"' EXIT INT TERM
    fails=0

    # Fixture tree: the real inputs plus headers regenerated from them (so it starts in sync).
    make_fixture() {   # $1 = dir
        mkdir -p "$1/scripts" "$1/src/api"
        cp "$ROOT/scripts/gen-embedded-html.sh" "$ROOT/scripts/gen-embedded-assets.sh" "$1/scripts/"
        cp -r "$ROOT/website" "$1/website"
        bash "$1/scripts/gen-embedded-html.sh" >/dev/null 2>&1
        bash "$1/scripts/gen-embedded-assets.sh" >/dev/null 2>&1
    }

    make_fixture "$fx/good"
    if check_tree "$fx/good" "$fx/scratch" >/dev/null 2>&1; then
        echo "  PASS  accept g1 (headers regenerated from the sources are accepted)"
    else
        echo "  FAIL  accept g1: an in-sync tree was rejected -- this guard would reject everything"
        fails=$((fails+1))
    fi

    # NEGATIVES: mutate the in-sync fixture one way at a time, check, restore from a backup.
    #   b1 one-byte comment edit in the wallet page, headers not regenerated
    #   b2 a byte appended to the miner page
    #   b3 a byte appended to an embedded script
    #   b4 a header edited by hand
    #   b5 a header deleted
    reject() {   # $1 = name, $2 = file (relative to fixture), $3 = mutation (append|delete)
        local name="$1" rel="$2" how="$3" f="$fx/good/$2"
        cp "$f" "$fx/backup"
        if [ "$how" = "delete" ]; then rm -f "$f"; else printf '// x\n' >> "$f"; fi
        if check_tree "$fx/good" "$fx/scratch" >/dev/null 2>&1; then
            echo "  FAIL  reject $name: a stale/missing header was accepted"
            fails=$((fails+1))
        else
            echo "  PASS  reject $name"
        fi
        cp "$fx/backup" "$f"
    }
    reject b1 website/wallet.html append
    reject b2 website/miner.html append
    reject b3 website/js/transaction-builder.js append
    reject b4 src/api/wallet_html.h append
    reject b5 src/api/wallet_assets.h delete


    echo
    if [ "$fails" -ne 0 ]; then
        echo "===== embedded wallet headers SELF-TEST: FAIL ($fails) ====="; exit 1
    fi
    echo "===== embedded wallet headers SELF-TEST: PASS (5 rejected, 1 accepted) ====="
    exit 0
fi

cd "$ROOT" || exit 2
out="$(check_tree "$ROOT" "$SCRATCH_PARENT")"; rc=$?
[ -n "$out" ] && printf '%s\n' "$out"
rmdir "$SCRATCH_PARENT" 2>/dev/null
if [ "$rc" -ne 0 ]; then
    echo "  fix: bash scripts/gen-embedded-html.sh && bash scripts/gen-embedded-assets.sh"
    echo "===== embedded wallet headers: FAIL ====="
    exit "$rc"
fi
echo "  - wallet_html.h, miner_html.h and wallet_assets.h match their website/ sources"
echo "===== embedded wallet headers: PASS ====="
exit 0
