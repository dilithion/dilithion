#!/usr/bin/env bash
################################################################
#  Build and install LevelDB 1.23 for the Windows release builds
#  (MSYS2 MINGW64 toolchain).
################################################################
#  Why this exists: MSYS2 removed mingw-w64-x86_64-leveldb from the
#  mingw64 package database in Oct 2026, so the release workflows can no
#  longer install it with pacman.
#
#  What it builds: the same library the v4.5.2 Windows release shipped,
#  MSYS2 package mingw-w64-x86_64-leveldb 1.23-3. That package was built
#  from upstream tag 1.23 as a Release shared library (libleveldb.dll),
#  C++14, -Werror stripped, with -DLEVELDB_USE_SNAPPY=OFF. Its DLL imports
#  no snappy, crc32c or tcmalloc library, so it writes table blocks
#  uncompressed and cannot read snappy-compressed blocks. A build that
#  linked snappy would write blocks the v4.5.2 Windows node cannot read,
#  so the library probes are forced off here instead of auto-detected,
#  and the result is checked before the script succeeds.
#
#  Usage: scripts/build-leveldb-windows.sh <install-prefix> <work-dir> [jobs]
#    release workflow: scripts/build-leveldb-windows.sh /mingw64 "$work" 4
#  Run from an MSYS2 MINGW64 shell (needs git, cmake, mingw32-make, gcc).
################################################################
set -euo pipefail

LEVELDB_TAG=1.23
LEVELDB_COMMIT=99b3c03b3284f5886f9ef9a4ef703d57373e61be
LEVELDB_URL=https://github.com/google/leveldb.git

PREFIX=${1:?usage: $0 <install-prefix> <work-dir> [jobs]}
WORK=${2:?usage: $0 <install-prefix> <work-dir> [jobs]}
JOBS=${3:-4}

SRC="$WORK/src"
BLD="$WORK/build"
rm -rf "$SRC" "$BLD"
mkdir -p "$WORK" "$PREFIX"

# Fetch the tag and verify it is the pinned commit.
git -c advice.detachedHead=false -c core.autocrlf=false \
    clone --quiet --depth 1 --branch "$LEVELDB_TAG" "$LEVELDB_URL" "$SRC"
GOT=$(git -C "$SRC" rev-parse HEAD)
if [ "$GOT" != "$LEVELDB_COMMIT" ]; then
    echo "ERROR: leveldb tag $LEVELDB_TAG is $GOT, expected $LEVELDB_COMMIT"
    exit 1
fi
echo "leveldb source: tag $LEVELDB_TAG = $GOT (verified)"

# As the MSYS2 package did: newer compiler warnings must not fail the build.
sed -e 's|-Werror||g' -i "$SRC/CMakeLists.txt"

# cmake is a native Windows program: hand it Windows-form paths.
cmake -S "$(cygpath -m "$SRC")" -B "$(cygpath -m "$BLD")" -G "MinGW Makefiles" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX="$(cygpath -m "$PREFIX")" \
    -DCMAKE_CXX_STANDARD=14 \
    -DBUILD_SHARED_LIBS=ON \
    -DLEVELDB_BUILD_TESTS=OFF \
    -DLEVELDB_BUILD_BENCHMARKS=OFF \
    -DLEVELDB_INSTALL=ON \
    -DHAVE_SNAPPY=OFF \
    -DHAVE_CRC32C=OFF \
    -DHAVE_TCMALLOC=OFF
cmake --build "$(cygpath -m "$BLD")" -j "$JOBS"
cmake --install "$(cygpath -m "$BLD")"

# Check the result matches the 1.23-3 package: no snappy compiled in, and
# the DLL imports nothing beyond the C/C++ runtime and system DLLs.
CFG="$BLD/include/port/port_config.h"
grep -q '^#define HAVE_SNAPPY 0' "$CFG" || { echo "ERROR: $CFG does not define HAVE_SNAPPY 0"; exit 1; }
DLL="$PREFIX/bin/libleveldb.dll"
[ -f "$DLL" ] || { echo "ERROR: $DLL was not installed"; exit 1; }
[ -f "$PREFIX/lib/libleveldb.dll.a" ] || { echo "ERROR: $PREFIX/lib/libleveldb.dll.a was not installed"; exit 1; }
IMPORTS=$(objdump -p "$DLL" | awk '/DLL Name/ {print tolower($3)}' | tr '\n' ' ')
echo "libleveldb.dll imports: $IMPORTS"
for dll in $IMPORTS; do
    case "$dll" in
        kernel32.dll|msvcrt.dll|libwinpthread-1.dll|libstdc++-6.dll|libgcc_s_seh-1.dll) ;;
        *) echo "ERROR: libleveldb.dll imports unexpected DLL: $dll"; exit 1 ;;
    esac
done
echo "OK: leveldb $LEVELDB_TAG installed to $PREFIX (no snappy); sha256 $(sha256sum "$DLL" | cut -d' ' -f1)"
