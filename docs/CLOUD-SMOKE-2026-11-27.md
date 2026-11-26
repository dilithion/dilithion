# Cloud smoke test, 2026-11-27

Purpose: check whether overnight build and test work can run in a cloud container instead of the home PC. One-off run. No node or miner was started, and no seed nodes were contacted.

## Machine
- OS: Ubuntu 24.04, Linux 6.18 x86_64
- CPUs: 4
- RAM: 15 GB
- Disk free: about 60 GB (the allowance is fixed per session)
- g++ 13.3.0, clang 18.1.3, cmake 3.28.3, GNU make 4.3, python3 3.11.18

## Dependencies
- Installed by the route in docs/BUILDING.md: build-essential, git, cmake, pkg-config, libleveldb-dev, libssl-dev, libgmp-dev, libgmpxx4ldbl, libboost-all-dev, python3, python3-pip.
- Installed, NOT in BUILDING.md: `libminiupnpc-dev`. The first build failed at src/net/upnp.cpp (miniupnpc/miniupnpc.h not found). The Makefile links -lminiupnpc.
- Submodules: `git submodule update --init --recursive` fails here, because the nested boringssl submodule under depends/openssl-src lives on boringssl.googlesource.com, which the sandbox proxy blocks (403). It is not needed, since the build uses system OpenSSL. Initialising chiavdf, libzmq and randomx directly worked.
- RandomX: `make depends` is Windows-only (MSYS generator). On Linux, RandomX had to be built by hand with `cmake .. && make` in depends/randomx/build, otherwise linking fails with "cannot find -lrandomx". BUILDING.md does not say this clearly.

## Build
- Target: `make -j4 tests-build` (the build half of `make tests`).
- Result: success after the two fixes above (miniupnpc, manual RandomX).
- Time: roughly 3 minutes of build work in total across three attempts (about 1 min, 0.5 min, plus RandomX and a few seconds). It is not a clean single-run timing.
- First errors: missing miniupnpc header, then missing -lrandomx.

## Tests
- Command: `scripts/run_test_suites.sh all` (what `make tests` runs), wall time 244 s (about 5 min with the shell wrapper).
- 80 suites ran, 0 failed, 10 quarantined (known issues recorded in the roster), 1 degraded (randomx_mode_test: large pages did not engage, so only the fallback path was exercised).
- The Boost `test_dilithion` binary was not run.

## Push
Branch cloud-smoke/dil-2026-11-27; the push result is reported in the run summary.

## Verdict
Build and unit tests work in the cloud. The biggest blocker is setup friction, not capacity: every fresh container needs apt packages, an undocumented miniupnpc dependency, a manual RandomX build, and non-recursive submodule init. A setup script or a prebuilt image would fix it. Large pages are unavailable, which degrades one test.
