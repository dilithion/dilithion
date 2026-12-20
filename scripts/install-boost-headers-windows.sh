#!/usr/bin/env bash
################################################################
#  Install the Boost headers for the Windows release builds
#  (MSYS2 MINGW64 toolchain).
################################################################
#  Why this exists: MSYS2 removed mingw-w64-x86_64-boost from the
#  mingw64 package database in Dec 2026, so the release workflows can no
#  longer install it with pacman.
#
#  What needs it: only the unit tests. Boost.Test is header-only here
#  (src/test/test_dilithion.cpp includes boost/test/included/unit_test.hpp);
#  no node or tool source includes Boost and nothing links it, so the
#  shipped programs do not depend on this step.
#
#  What it installs: the headers of the same Boost release the v4.6.0
#  Windows build used (1.92.0), from Boost's own GitHub release, checked
#  by sha256 (the digest GitHub publishes for the file). The macOS release
#  workflows use the same file and digest: change all three together.
#
#  Usage: scripts/install-boost-headers-windows.sh <install-prefix> <work-dir>
#    release workflow: scripts/install-boost-headers-windows.sh /mingw64 "$work"
#  Run from an MSYS2 shell (needs curl, tar, sha256sum).
################################################################
set -euo pipefail

BOOST_VER=1.92.0
BOOST_SHA256=e2a814b3a158ab482c7a3d330f8bf5a7a8423d258a4e2fb396996e00fcee2111
BOOST_URL="https://github.com/boostorg/boost/releases/download/boost-${BOOST_VER}/boost-${BOOST_VER}-b2-nodocs.tar.gz"

PREFIX=${1:?usage: $0 <install-prefix> <work-dir>}
WORK=${2:?usage: $0 <install-prefix> <work-dir>}

if [ -e "$PREFIX/include/boost" ]; then
    echo "ERROR: $PREFIX/include/boost already exists; not mixing two Boost versions"
    exit 1
fi
mkdir -p "$WORK" "$PREFIX/include"

TARBALL="$WORK/boost.tar.gz"
curl -fsSL --retry 3 --max-time 600 -o "$TARBALL" "$BOOST_URL"
echo "${BOOST_SHA256}  $TARBALL" | sha256sum -c - || { echo "ERROR: the Boost download does not match its pinned sha256"; exit 1; }

# Headers only: the archive's own boost/ folder goes where the package put it.
tar -xzf "$TARBALL" -C "$PREFIX/include" --strip-components=1 "boost-${BOOST_VER}/boost"

HDR="$PREFIX/include/boost/test/included/unit_test.hpp"
[ -f "$HDR" ] || { echo "ERROR: $HDR was not installed"; exit 1; }
GOT=$(sed -n 's/^#define BOOST_LIB_VERSION "\(.*\)"/\1/p' "$PREFIX/include/boost/version.hpp" | tr -d '\r')
WANT=$(echo "${BOOST_VER%.0}" | tr . _)
[ "$GOT" = "$WANT" ] || { echo "ERROR: installed Boost says '$GOT', expected '$WANT'"; exit 1; }
echo "OK: Boost $BOOST_VER headers installed to $PREFIX/include ($(find "$PREFIX/include/boost" -type f | wc -l) files)"
