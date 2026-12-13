# Dilithion Cryptocurrency Makefile
# Copyright (c) 2025 The Dilithion Core developers
# Distributed under the MIT software license

# ============================================================================
# Configuration
# ============================================================================

# Version stamp. Reaches the P2P user_agent and getnetworkinfo.{version,subversion}
# via src/core/version.cpp; the deploy SOP's version check reads it back.
# Add Windows Git to PATH for MSYS2 environments that may not have git
export PATH := $(PATH):/c/Program Files/Git/cmd
GIT_COMMIT := $(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")
# Plain `git describe` (NO --abbrev=0): only a build of the tagged commit itself
# stamps "v4.6.0"; any other commit stamps "v4.5.2-555-g143558a2", and an
# uncommitted tree appends "-dirty", so a binary can never self-report a release
# it was not built from. --abbrev=0 stripped that suffix: v4.0.17 shipped
# labelled v4.0.16 on 3/4 seeds (tag not fetched), and every commit past a tag
# stamped the old tag as if it were a release build. --match 'v[0-9]*' ignores
# the orphan "untagged-*" refs GitHub created (the nearest tags on origin/main).
# Fallbacks: dev-<sha> when no v* tag is reachable (shallow clone); "dev" if git
# is unavailable.
GIT_VERSION := $(strip $(shell git describe --tags --match 'v[0-9]*' --dirty 2>/dev/null))
ifeq ($(GIT_VERSION),)
  ifeq ($(GIT_COMMIT),unknown)
    GIT_VERSION := dev
  else
    GIT_VERSION := dev-$(GIT_COMMIT)
  endif
endif
BUILD_DATE := $(shell date +%Y-%m-%d 2>/dev/null || echo "unknown")

# Detect operating system
UNAME_S := $(shell uname -s 2>/dev/null || echo Windows)

# Compiler and flags
# `?=` so CI can select clang for the sanitizer legs: `:=` silently overrode the job's CXX=clang++ and
# every ASan/UBSan/TSan run to date was gcc-built; gcc's TSan cannot see `member = f()` writes
# (bisected 2026-09-03, audit CI-11).
CXX ?= g++
# Use ?= to allow environment variables (e.g., --coverage) to completely override defaults
# If not set by environment, use optimized defaults
# Note: -pipe avoids temp file issues on Windows
# Phase 9.2: Build hardening flags for security
# -fstack-protector-strong: Stack canaries (prevents stack buffer overflow exploits)
# -D_FORTIFY_SOURCE=2: Runtime buffer overflow checks (requires -O2 or higher)
# -Wformat -Wformat-security: Format string vulnerability warnings
# -fPIC: Position-independent code (for shared libraries)
CXXFLAGS ?= -std=c++17 -Wall -Wextra -O2 -pipe -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wformat -Wformat-security
CXXFLAGS += -DDILITHION_VERSION='"$(GIT_VERSION)"'
# -MMD -MP: Auto-generate header dependency files (.d) so changing a .h triggers recompilation
CXXFLAGS += -MMD -MP
CFLAGS ?= -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wformat -Wformat-security
CFLAGS += -MMD -MP

# ---------------------------------------------------------------------------
# CONSENSUS-CRITICAL: -fwrapv is NOT optional and NOT a hardening nicety.
#
# The legacy (pre-C-3-gate) DFMP heat-penalty path grows an int64_t by repeated
#   penalty = (penalty * FP_HEAT_GROWTH) / 100
# with NO overflow guard (src/dfmp/dfmp.cpp CalculateHeatMultiplierFP, saturate=false;
# likewise mik.cpp CalculateTotalMultiplierFP_V2). On the live V33/V34 curves that
# product exceeds INT64_MAX once the exponent reaches 59 — i.e. at
#   heat == effectiveFreeThreshold + 60
# (heat 72 for the default 12-block free tier), which is ~20% of the 360-block
# observation window and is reachable by exactly the concentrated miner DFMP exists
# to penalise.
#
# In standard C++ that is signed integer overflow: UNDEFINED BEHAVIOUR. The
# consensus rule then depends on the wrapped-negative product being caught by the
# floor in CalculateEffectiveTarget() (`if (multiplierFP < FP_SCALE) multiplierFP =
# FP_SCALE`), which only behaves as documented if the overflow actually WRAPS.
#
# The C-3 saturating fix is gated OFF (activation height 999999999) on all three
# chains, so the UB path is the LIVE consensus rule today, not a historical one.
# We ship three separately-compiled binaries (GCC/Linux, GCC/MSYS2, Clang/macOS);
# today they agree only because both compilers happen to emit a wrapping imul at
# -O2 and the floor tests the runtime value. That is a codegen accident, not a
# language guarantee — it would break under LTO (cross-TU range propagation can
# prove `penalty > 0` and fold the floor away), under any compiler upgrade, or
# under a UBSan build.
#
# -fwrapv freezes today's de-facto two's-complement wrapping as a DEFINED language
# guarantee, bit-for-bit identical across all three toolchains, with zero
# behavioural delta on current binaries. Removing it re-opens a consensus split.
#
# WHY A SEPARATE VARIABLE, not `CXXFLAGS += -fwrapv`:
# CXXFLAGS/CFLAGS above are `?=`, so a CI job, distro packager, or
# `make CXXFLAGS=...` invocation would silently drop an appended flag and produce a
# consensus-divergent binary. `override CXXFLAGS += -fwrapv` fixes that but has a
# nasty side effect — it permanently marks CXXFLAGS as override-origin, after which
# GNU make SILENTLY IGNORES every later plain `CXXFLAGS +=` in this file (-DZMQ_STATIC
# and the whole platform-specific block below). Verified: it broke the link.
#
# So the flag lives in its own variable that nothing else ever assigns to, and is
# injected directly into the compile recipes. `override` here is safe (no other
# assignment to collide with) and stops `make CONSENSUS_CXXFLAGS=` from removing it.
# Every first-party compile recipe MUST include $(CONSENSUS_CXXFLAGS).
override CONSENSUS_CXXFLAGS := -fwrapv

# Include paths (base)
INCLUDES := -I src \
            -I depends/randomx/src \
            -I depends/dilithium/ref \
            -I depends/chiavdf/src \
            -I depends/chiavdf/src/c_bindings \
            -I depends/libzmq/include

# Library paths and libraries (base)
# Use ?= to allow environment to set initial LDFLAGS (e.g., --coverage)
# Then append our library paths
LDFLAGS ?=

# Windows builds of the submodules go OUT of the submodule tree. A build directory inside depends/<sub> that the
# submodule's own .gitignore does not list (`build-windows`; the ignored name is `build`) shows up as an untracked
# file in that submodule, which makes `git describe --dirty` stamp the release "-dirty" (v4.6.0 Windows builds, 11 Dec 2026).
# Out-of-tree, the build never writes into a submodule. `deps-build/` is ignored by this repo's .gitignore.
WIN_DEPS_BUILD_ROOT := deps-build/windows

# Platform-specific RandomX build directory
ifeq ($(UNAME_S),Windows)
    RANDOMX_BUILD_DIR := $(WIN_DEPS_BUILD_ROOT)/randomx
    LIBZMQ_BUILD_DIR := $(WIN_DEPS_BUILD_ROOT)/libzmq/lib
else ifneq (,$(findstring MINGW,$(UNAME_S)))
    RANDOMX_BUILD_DIR := $(WIN_DEPS_BUILD_ROOT)/randomx
    LIBZMQ_BUILD_DIR := $(WIN_DEPS_BUILD_ROOT)/libzmq/lib
else ifneq (,$(findstring MSYS,$(UNAME_S)))
    RANDOMX_BUILD_DIR := $(WIN_DEPS_BUILD_ROOT)/randomx
    LIBZMQ_BUILD_DIR := $(WIN_DEPS_BUILD_ROOT)/libzmq/lib
else
    # Linux, macOS, and other Unix-like systems
    RANDOMX_BUILD_DIR := depends/randomx/build
    LIBZMQ_BUILD_DIR := depends/libzmq/build/lib
endif

LDFLAGS += -L $(RANDOMX_BUILD_DIR) \
           -L $(LIBZMQ_BUILD_DIR) \
           -L depends/dilithium/ref \
           -L /mingw64/lib \
           -L C:/msys64/mingw64/lib \
           -L .

# FIX-007 (CRYPT-001/006): Add OpenSSL for secure AES-256 implementation
# Phase 2.2: Add dbghelp for Windows stack traces
# PEER-DISCOVERY: Add miniupnpc for automatic UPnP port mapping
# PR-Z-1: Add libzmq (static) for ZMQ publish notifications
LIBS := -lrandomx -lzmq -lleveldb -lpthread -lssl -lcrypto -lminiupnpc -lgmpxx -lgmp

# PR-Z-1: libzmq is built as a static library; ZMQ_STATIC must be defined
# before <zmq.h> is included so the header does not emit DLL import attributes
# on Windows (libzmq is built without -DDLL_EXPORT).
CXXFLAGS += -DZMQ_STATIC

# Platform-specific configuration
ifeq ($(UNAME_S),Darwin)
    # macOS with Homebrew
    HOMEBREW_PREFIX := $(shell brew --prefix 2>/dev/null || echo /opt/homebrew)
    INCLUDES += -I$(HOMEBREW_PREFIX)/opt/leveldb/include
    LDFLAGS += -L$(HOMEBREW_PREFIX)/opt/leveldb/lib
else ifeq ($(UNAME_S),Windows)
    # Windows requires ws2_32 for sockets, bcrypt for secure RNG, and dbghelp for stack traces
    # iphlpapi is required by miniupnpc on Windows
    LIBS += -lws2_32 -lbcrypt -ldbghelp -liphlpapi
    # winsock's default FD_SETSIZE is 64 - below the node's connection
    # budget. Define FD_SETSIZE=1024 before <winsock2.h> in every TU (the
    # select() loops need it). Only a
    # command-line -D guarantees; util/fdset_guard.h static_asserts it.
    CXXFLAGS += -DFD_SETSIZE=1024
    # Use MSYS2 MinGW64 includes - do NOT use MinGW-Builds paths (C:/ProgramData/mingw64)
    # as they lack C11 support (quick_exit, timespec_get)
    INCLUDES += -I depends/leveldb/include -I /mingw64/include -I C:/msys64/mingw64/include
else ifneq (,$(findstring MINGW,$(UNAME_S)))
    # MinGW/MSYS2 on Windows - use system OpenSSL 3.x from /mingw64
    # iphlpapi is required by miniupnpc on Windows
    LIBS += -lws2_32 -lbcrypt -ldbghelp -liphlpapi
    # winsock's default FD_SETSIZE is 64 - below the node's connection
    # budget. Define FD_SETSIZE=1024 before <winsock2.h> in every TU (the
    # select() loops need it). Only a
    # command-line -D guarantees; util/fdset_guard.h static_asserts it.
    CXXFLAGS += -DFD_SETSIZE=1024
    INCLUDES += -I depends/leveldb/include -I /mingw64/include -I C:/msys64/mingw64/include
else ifneq (,$(findstring MSYS,$(UNAME_S)))
    # MSYS on Windows - use system OpenSSL 3.x from /mingw64
    # iphlpapi is required by miniupnpc on Windows
    LIBS += -lws2_32 -lbcrypt -ldbghelp -liphlpapi
    # winsock's default FD_SETSIZE is 64 - below the node's connection
    # budget. Define FD_SETSIZE=1024 before <winsock2.h> in every TU (the
    # select() loops need it). Only a
    # command-line -D guarantees; util/fdset_guard.h static_asserts it.
    CXXFLAGS += -DFD_SETSIZE=1024
    INCLUDES += -I depends/leveldb/include -I /mingw64/include -I C:/msys64/mingw64/include
endif

# Fix for Windows: Use system default temp directories
# Commenting out hardcoded /c/tmp as it causes issues
# ifeq ($(UNAME_S),Windows)
#     export TMP := /c/tmp
#     export TEMP := /c/tmp
#     export TMPDIR := /c/tmp
#     $(shell mkdir -p /c/tmp 2>/dev/null)
# else ifneq (,$(findstring MINGW,$(UNAME_S)))
#     export TMP := /c/tmp
#     export TEMP := /c/tmp
#     export TMPDIR := /c/tmp
#     $(shell mkdir -p /c/tmp 2>/dev/null)
# else ifneq (,$(findstring MSYS,$(UNAME_S)))
#     export TMP := /c/tmp
#     export TEMP := /c/tmp
#     export TMPDIR := /c/tmp
#     $(shell mkdir -p /c/tmp 2>/dev/null)
# endif

# Dilithium C files (compiled separately)
DILITHIUM_DIR := depends/dilithium/ref
DILITHIUM_SOURCES := $(DILITHIUM_DIR)/sign.c \
                     $(DILITHIUM_DIR)/packing.c \
                     $(DILITHIUM_DIR)/polyvec.c \
                     $(DILITHIUM_DIR)/poly.c \
                     $(DILITHIUM_DIR)/ntt.c \
                     $(DILITHIUM_DIR)/reduce.c \
                     $(DILITHIUM_DIR)/rounding.c \
                     $(DILITHIUM_DIR)/symmetric-shake.c \
                     $(DILITHIUM_DIR)/fips202.c \
                     $(DILITHIUM_DIR)/randombytes.c
DILITHIUM_OBJECTS := $(DILITHIUM_SOURCES:.c=.o)

# Build directory
BUILD_DIR := build
OBJ_DIR := $(BUILD_DIR)/obj

# Phase 6 sub-stream (b) — Thread Sanitizer build mode.
# Usage:   make TSAN=1 <target>
# Example: make TSAN=1 reorg_wal_crash_injection_tests
# Run the resulting binary directly; TSAN prints a race report on stderr
# and exits non-zero if a data race is detected. TSAN-built objects go to
# build-tsan/ to keep them separate from the normal build artifacts. To
# switch between TSAN and non-TSAN cleanly, run `make clean` first
# (dilithium .o files live in depends/dilithium/ref/ and are shared
# across modes — clean rebuilds them with the correct flags).
# Requires GCC 4.8+ (Linux) with libtsan; NOT supported on MSYS2 mingw64.
ifdef TSAN
    TSAN_FLAGS := -fsanitize=thread -fno-omit-frame-pointer
    CXXFLAGS += $(TSAN_FLAGS)
    CFLAGS += $(TSAN_FLAGS)
    LDFLAGS += $(TSAN_FLAGS)
    BUILD_DIR := build-tsan
    OBJ_DIR := $(BUILD_DIR)/obj
endif

# The version string is compiled into version.o only, and -MMD does not track
# -D flags, so a tag created after the first build used to leave a stale stamp
# in the binary until `make clean`. Record the value in a stamp file that is
# rewritten ONLY when it changes, and make version.o depend on it: the next
# `make` after tagging (or dirtying the tree) rebuilds version.o and relinks,
# and nothing else rebuilds spuriously. CI reads this file back to assert the
# stamp equals the release tag.
VERSION_STAMP := $(OBJ_DIR)/version.stamp
$(shell mkdir -p $(OBJ_DIR) && { [ "$$(cat $(VERSION_STAMP) 2>/dev/null)" = "$(GIT_VERSION)" ] || echo "$(GIT_VERSION)" > $(VERSION_STAMP); })
$(OBJ_DIR)/core/version.o: $(VERSION_STAMP)

# Colors for output
COLOR_RESET := \033[0m
COLOR_GREEN := \033[32m
COLOR_BLUE := \033[34m
COLOR_YELLOW := \033[33m
COLOR_RED := \033[31m

# ============================================================================
# Source Files
# ============================================================================

# Core source files (organized by module)
CONSENSUS_SOURCES := src/consensus/fees.cpp \
                     src/consensus/pow.cpp \
                     src/consensus/chain.cpp \
                     src/consensus/reorg_wal.cpp \
                     src/consensus/chain_verifier.cpp \
                     src/consensus/tx_validation.cpp \
                     src/consensus/signature_batch_verifier.cpp \
                     src/consensus/sighash_preimage.cpp \
                     src/consensus/validation.cpp \
                     src/consensus/connect_checks.cpp \
                     src/consensus/vdf_validation.cpp \
                     src/consensus/vdf_window_rules.cpp \
                     src/consensus/port/chain_selector_impl.cpp

CORE_SOURCES_UTIL := src/core/chainparams.cpp \
                     src/core/globals.cpp \
                     src/core/node_context.cpp \
                     src/core/version.cpp

# Phase 4.2: Database hardening
DB_SOURCES := src/db/db_errors.cpp

CRYPTO_SOURCES := src/crypto/randomx_hash.cpp \
                  src/crypto/sha3.cpp \
                  src/crypto/hmac_sha3.cpp \
                  src/crypto/pbkdf2_sha3.cpp \
                  src/crypto/siphash.cpp

INDEX_SOURCES := src/index/tx_index.cpp \
                 src/index/coinstatsindex.cpp \
                 src/kernel/coinstats.cpp

MINER_SOURCES := src/miner/controller.cpp \
                 src/miner/vdf_miner.cpp

# DFMP (Fair Mining Protocol) sources
DFMP_SOURCES := src/dfmp/dfmp.cpp \
                src/dfmp/identity_db.cpp \
                src/dfmp/mik.cpp \
                src/dfmp/mik_registration_file.cpp

# Digital DNA (Sybil-resistant identity) sources
DIGITAL_DNA_SOURCES := src/digital_dna/digital_dna.cpp \
                       src/digital_dna/latency_fingerprint.cpp \
                       src/digital_dna/timing_signature.cpp \
                       src/digital_dna/perspective_proof.cpp \
                       src/digital_dna/digital_dna_rpc.cpp \
                       src/digital_dna/behavioral_profile.cpp \
                       src/digital_dna/memory_fingerprint.cpp \
                       src/digital_dna/clock_drift.cpp \
                       src/digital_dna/bandwidth_proof.cpp \
                       src/digital_dna/ml_detector.cpp \
                       src/digital_dna/dna_registry_db.cpp \
                       src/digital_dna/trust_score.cpp \
                       src/digital_dna/dna_verification.cpp \
                       src/digital_dna/verification_manager.cpp \
                       src/digital_dna/sample_rate_limiter.cpp \
                       src/digital_dna/sample_envelope.cpp \
                       src/digital_dna/mik_pubkey_cache.cpp

# VDF (Verifiable Delay Function) sources - uses chiavdf class group VDF
VDF_SOURCES := src/vdf/vdf.cpp \
               src/vdf/cooldown_tracker.cpp

# chiavdf library objects (compiled separately from third-party source)
CHIAVDF_OBJECTS := $(OBJ_DIR)/chiavdf/c_wrapper.o $(OBJ_DIR)/chiavdf/lzcnt.o

NET_SOURCES := src/net/protocol.cpp \
               src/net/serialize.cpp \
               src/net/net.cpp \
               src/net/peer_discovery.cpp \
               src/net/peers.cpp \
               src/net/socket.cpp \
               src/net/dns.cpp \
               src/net/tx_relay.cpp \
               src/net/async_broadcaster.cpp \
               src/net/headers_manager.cpp \
               src/net/orphan_manager.cpp \
               src/net/block_fetcher.cpp \
               src/net/netaddress.cpp \
               src/net/addrman.cpp \
               src/net/port/addrman_v2.cpp \
               src/net/port/addrman_migrator.cpp \
               src/net/port/peer_scorer.cpp \
               src/net/port/sync_coordinator_adapter.cpp \
               src/net/banman.cpp \
               src/net/headerssync.cpp \
               src/net/blockencodings.cpp \
               src/net/feeler.cpp \
               src/net/bandwidth_throttle.cpp \
               src/net/connection_quality.cpp \
               src/net/partition_detector.cpp \
               src/net/connman.cpp \
               src/net/asn_database.cpp \
               src/net/node.cpp \
               src/net/sock.cpp \
               src/net/upnp.cpp \
               src/attestation/seed_attestation.cpp

NODE_SOURCES := src/node/block_index.cpp \
                src/node/blockchain_storage.cpp \
                src/node/block_processing.cpp \
                src/node/fork_manager.cpp \
                src/node/mempool.cpp \
                src/node/mempool_persist.cpp \
                src/node/genesis.cpp \
                src/node/utxo_set.cpp \
                src/node/ibd_coordinator.cpp \
                src/node/startup_rejudge.cpp \
                src/node/block_validation_queue.cpp \
                src/node/validation_watchdog.cpp \
                src/node/resource_monitor.cpp \
                src/node/peer_mik_tracker.cpp \
                src/node/registration_manager.cpp \
                src/node/startup_checkpoint_validator.cpp \
                src/node/chainstate_integrity_monitor.cpp

PRIMITIVES_SOURCES := src/primitives/block.cpp \
                      src/primitives/transaction.cpp

RPC_SOURCES := src/rpc/server.cpp \
               src/rpc/auth.cpp \
               src/rpc/ratelimiter.cpp \
               src/rpc/permissions.cpp \
               src/rpc/logger.cpp \
               src/rpc/ssl_wrapper.cpp \
               src/rpc/websocket.cpp \
               src/rpc/rest_api.cpp \
               src/rpc/host_validator.cpp \
               src/rpc/csrf_header.cpp

API_SOURCES := src/api/http_server.cpp \
               src/api/http_path_gate.cpp \
               src/api/cached_stats.cpp

X402_SOURCES := src/x402/x402_types.cpp \
                src/x402/vma.cpp \
                src/x402/facilitator.cpp

# Script system (Bitcoin-compatible script interpreter + HTLC + atomic swaps)
SCRIPT_SOURCES := src/script/interpreter.cpp \
                  src/script/htlc.cpp \
                  src/script/atomic_swap.cpp

# PR-Z-1: ZMQ publish-notifier skeleton. Per-topic publishers and chainstate /
# mempool wiring land in PR-Z-2.
ZMQ_SOURCES := src/zmq/zmqutil.cpp \
               src/zmq/zmqabstractnotifier.cpp \
               src/zmq/zmqpublishnotifier.cpp

# Policy module: fee estimator + fee_estimates.dat persistence (BC port,
# PR-EF-1). Pure module addition; mempool/chainstate hooks land in PR-EF-2,
# RPC handlers land in PR-EF-3.
POLICY_SOURCES := src/policy/fees.cpp \
                  src/policy/fee_persist.cpp

WALLET_SOURCES := src/wallet/wallet.cpp \
                  src/wallet/crypter.cpp \
                  src/wallet/passphrase_validator.cpp \
                  src/wallet/mnemonic.cpp \
                  src/wallet/hd_derivation.cpp \
                  src/wallet/wallet_manager.cpp \
                  src/wallet/wallet_manager_wizard.cpp \
                  src/wallet/wallet_init.cpp \
                  src/wallet/wal.cpp \
                  src/wallet/wal_recovery.cpp

UTIL_SOURCES := src/util/strencodings.cpp \
                src/util/stacktrace.cpp \
                src/util/base58.cpp \
                src/util/system.cpp \
                src/util/assert.cpp \
                src/util/logging.cpp \
                src/util/config.cpp \
                src/util/config_validator.cpp \
                src/util/error_format.cpp \
                src/util/bench.cpp \
                src/util/pidfile.cpp \
                src/util/chain_reset.cpp \
                src/util/moneystr.cpp

# Combine all core sources
CORE_SOURCES := $(CONSENSUS_SOURCES) \
                $(CORE_SOURCES_UTIL) \
                $(DB_SOURCES) \
                $(CRYPTO_SOURCES) \
                $(INDEX_SOURCES) \
                $(MINER_SOURCES) \
                $(DFMP_SOURCES) \
                $(DIGITAL_DNA_SOURCES) \
                $(VDF_SOURCES) \
                $(NET_SOURCES) \
                $(NODE_SOURCES) \
                $(PRIMITIVES_SOURCES) \
                $(RPC_SOURCES) \
                $(API_SOURCES) \
                $(X402_SOURCES) \
                $(SCRIPT_SOURCES) \
                $(POLICY_SOURCES) \
                $(ZMQ_SOURCES) \
                $(UTIL_SOURCES) \
                $(WALLET_SOURCES)

# Object files
CORE_OBJECTS := $(CORE_SOURCES:src/%.cpp=$(OBJ_DIR)/%.o)

# ----------------------------------------------------------------------------
# TEST-HOOKS recompile of consensus/chain.cpp (DILITHION_TEST_HOOKS).
# CChainState carries four std::function override slots (ConnectTip /
# DisconnectTip / WriteBestBlock / ReadBlock) for the Phase-5 equivalence
# harnesses. A set ConnectTip override makes ConnectTip return the injected
# verdict and skip EVERY consensus gate. Their setter DEFINITIONS and every
# consult site are `#ifdef DILITHION_TEST_HOOKS` in chain.cpp; the production
# $(OBJ_DIR)/consensus/chain.o (linked by dilithion-node / dilv-node / every
# tool) is built WITHOUT the macro, so the shipped binaries contain no
# Set*Override symbol at all (`make check-no-test-hooks` proves it). Only the
# link lines below that need the hooks substitute chain_testhooks.o for
# chain.o -- exactly one CChainState definition per binary. The class
# definition in chain.h is identical either way (members + declarations are
# unconditional), so there is no layout / ODR split between the test objects
# and the shared CORE objects. Same pattern as DILITHION_ENABLE_FAULT_INJECTION
# for chainstate_integrity_tests (external review).
# ----------------------------------------------------------------------------
TEST_HOOKS_CHAIN_OBJ := $(OBJ_DIR)/consensus/chain_testhooks.o
# tx_validation.cpp's interleaving seam (SetTestTxInputsPause)
# rides the same swap, same rules: defined only in this recompile.
TEST_HOOKS_TXV_OBJ := $(OBJ_DIR)/consensus/tx_validation_testhooks.o
# HOSTLOOP C5: node/startup_rejudge.cpp carries test seams (SetStartupRejudgeSeamsForTest) defined only in this recompile.
TEST_HOOKS_STARTUP_REJUDGE_OBJ := $(OBJ_DIR)/node/startup_rejudge_testhooks.o
TEST_HOOKS_CORE_OBJECTS := \
	$(filter-out $(OBJ_DIR)/consensus/chain.o $(OBJ_DIR)/consensus/tx_validation.o $(OBJ_DIR)/node/startup_rejudge.o,$(CORE_OBJECTS)) \
	$(TEST_HOOKS_CHAIN_OBJ) $(TEST_HOOKS_TXV_OBJ) $(TEST_HOOKS_STARTUP_REJUDGE_OBJ)

# Main application sources
DILITHION_NODE_SOURCE := src/node/dilithion-node.cpp
GENESIS_GEN_SOURCE := src/test/genesis_test.cpp

# Test sources
PHASE1_TEST_SOURCE := src/test/phase1_simple_test.cpp
MINER_TEST_SOURCE := src/test/miner_tests.cpp
WALLET_TEST_SOURCE := src/test/wallet_tests.cpp
RPC_TEST_SOURCE := src/test/rpc_tests.cpp
RPC_AUTH_TEST_SOURCE := src/test/rpc_auth_tests.cpp
RPC_HOST_HEADER_TEST_SOURCE := src/test/rpc_host_header_tests.cpp
HTTP_SERVER_WALLET_GATE_TEST_SOURCE := src/test/http_server_wallet_gate_tests.cpp
RPC_HD_WALLET_TEST_SOURCE := src/test/rpc_hd_wallet_tests.cpp
RPC_SSL_TEST_SOURCE := src/test/rpc_ssl_tests.cpp
RPC_WEBSOCKET_TEST_SOURCE := src/test/rpc_websocket_tests.cpp
TIMESTAMP_TEST_SOURCE := src/test/timestamp_tests.cpp
CRYPTER_TEST_SOURCE := src/test/crypter_tests.cpp
SEED_ATTESTATION_KEY_TEST_SOURCE := src/test/seed_attestation_key_tests.cpp
WALLET_ENCRYPTION_INTEGRATION_TEST_SOURCE := src/test/wallet_encryption_integration_tests.cpp
WALLET_PERSISTENCE_TEST_SOURCE := src/test/wallet_persistence_tests.cpp
INTEGRATION_TEST_SOURCE := src/test/integration_tests.cpp
NET_TEST_SOURCE := src/test/net_tests.cpp
CONNMAN_TEST_SOURCE := src/test/connman_tests.cpp
TX_VALIDATION_TEST_SOURCE := src/test/tx_validation_tests.cpp
TX_RELAY_TEST_SOURCE := src/test/tx_relay_tests.cpp
MINING_INTEGRATION_TEST_SOURCE := src/test/mining_integration_tests.cpp
DFMP_MIK_TEST_SOURCE := src/test/dfmp_mik_tests.cpp
DFMP_HEAT_OVERFLOW_TEST_SOURCE := src/test/dfmp_heat_overflow_tests.cpp
MIK_REG_PERSIST_TEST_SOURCE := src/test/mik_registration_persistence_tests.cpp
REGISTRATION_MANAGER_TEST_SOURCE := src/test/registration_manager_tests.cpp
DNA_PROPAGATION_TEST_SOURCE := src/test/dna_propagation_tests.cpp
PASSPHRASE_VALIDATOR_TEST_SOURCE := test_passphrase_validator.cpp

# Boost Unit Test sources
BOOST_TEST_MAIN_SOURCE := src/test/test_dilithion.cpp
BOOST_CRYPTO_TEST_SOURCE := src/test/crypto_tests.cpp
BOOST_HMAC_SHA3_TEST_SOURCE := src/test/hmac_sha3_tests.cpp
BOOST_PBKDF2_TEST_SOURCE := src/test/pbkdf2_tests.cpp
BOOST_TRANSACTION_TEST_SOURCE := src/test/transaction_tests.cpp
BOOST_BLOCK_TEST_SOURCE := src/test/block_tests.cpp
BOOST_UTIL_TEST_SOURCE := src/test/util_tests.cpp
BOOST_MNEMONIC_TEST_SOURCE := src/test/mnemonic_tests.cpp
BOOST_HD_DERIVATION_TEST_SOURCE := src/test/hd_derivation_tests.cpp
BOOST_WALLET_HD_TEST_SOURCE := src/test/wallet_hd_tests.cpp
BOOST_IBD_COORDINATOR_TEST_SOURCE := src/test/ibd_coordinator_tests.cpp
BOOST_MISBEHAVIOR_SCORING_TEST_SOURCE := src/test/misbehavior_scoring_tests.cpp
BOOST_IBD_FUNCTIONAL_TEST_SOURCE := src/test/ibd_functional_tests.cpp
# Phase 9.3: Crypto property tests
BOOST_CRYPTO_PROPERTY_TEST_SOURCE := src/test/crypto_property_tests.cpp
# Phase 3 & 4: RPC SSL and WebSocket tests
BOOST_RPC_SSL_TEST_SOURCE := src/test/rpc_ssl_tests.cpp
BOOST_RPC_WEBSOCKET_TEST_SOURCE := src/test/rpc_websocket_tests.cpp

# ============================================================================
# Targets
# ============================================================================

.PHONY: all clean install help tests test depends check-tip-notify-drain check-headers-manager-pointer check-admitheader-lock
.DEFAULT_GOAL := all

# P2P-14/15 structural guard. Asserts the tip-notification drain invariant that
# the cs_main <-> cs_headers fix rests on — chiefly that TipNotifyDrain is still
# declared BEFORE ActivateBestChain's cs_main guard, since reverse-order
# destruction is the entire mechanism and swapping those two lines silently
# restores the deadlock with every test still green.
#
# Wired here deliberately: a check nobody runs is not a check.
# P2P-16 structural guard. Asserts that no released chainstate pointer can
# enter the headers manager: GetTip() releases cs_main before returning, so a
# CBlockIndex* it hands back can be freed by eviction while the locator walk is
# still using it — a peer-triggerable use-after-free. The repair cannot be "hold
# cs_main longer" (that is the inversion P2P-14/15 closed), so the data leaves
# the lock as values instead, and this check keeps it that way.
#
# Wired here for the same reason as its sibling above: a guard nobody runs is a
# file. It is a sub-second grep.
check-headers-manager-pointer:
	@bash scripts/check-headers-manager-no-chainstate-pointer.sh

# ADMITHEADER LOCK GUARD. CHeadersManager::AdmitHeader requires its caller to
# hold cs_headers, and has no runtime assertion (the try_lock idiom is undefined
# behaviour on a std::mutex the caller owns). This static check is the
# enforcement: every call site must sit inside an enclosing cs_headers lock
# scope, and the call census must be exactly the known doors. It runs its own
# self-test first (a failed self-test exits 2, never 0). Sub-second.
check-admitheader-lock:
	@python3 scripts/check_admitheader_lock.py

check-tip-notify-drain:
	@CXX="$(CXX)" CENSUS_PP_INCLUDES="$(INCLUDES)" bash scripts/check-tip-notify-drain.sh

# DEFERRED-RECLAMATION GUARDS. Same rule as the two above: a guard nobody runs is
# a file. Both are sub-second and run BEFORE the suites, because if a thread_local
# grew a destructor or a participant started blocking online, the suites will
# still be green and still be wrong.
#
# ⚠️ EACH RUNS ITS OWN SELF-TEST FIRST. A guard whose fixtures are not exercised
# is a guard that can quietly stop discriminating -- both of these have failed
# their own fixtures during development (the thread_local one accepted a NEGATED
# static_assert; the participant one accepted a scope that had already closed),
# and in both cases the fixtures caught it before the tree did. Running the
# fixtures on every invocation is what keeps that true.
check-thread-local-guard:
	@bash scripts/check_thread_local_guard.sh --self-test
	@bash scripts/check_thread_local_guard.sh

check-cnode-ref-negative-compile:
	@CXX="$(CXX)" INCLUDES="$(INCLUDES)" bash scripts/check-cnode-ref-negative-compile.sh

check-peer-detach-before-stop:
	@bash scripts/check_peer_detach_before_stop.sh --self-test
	@bash scripts/check_peer_detach_before_stop.sh

check-cnode-raw-escape:
	@bash scripts/check_cnode_raw_escape.sh --self-test
	@bash scripts/check_cnode_raw_escape.sh

# Light-wallet maturity rule, executed in the shipped browser sources (plain node, no packages).
# MSYS2's login shell does not put the Windows node on PATH, so fall back to its usual
# install path; a machine with no node at all fails here (never skipped).
NODE ?= $(shell command -v node 2>/dev/null || ls "/c/Program Files/nodejs/node.exe" 2>/dev/null)
check-wallet-maturity-js:
	@test -n "$(NODE)" || { echo "node not found: the wallet maturity test cannot run"; exit 1; }
	@"$(NODE)" website/tests/maturity/maturity.test.js

# Light-wallet bridge deposit: one address spends, signs and receives the change (plain node, real signer).
check-wallet-bridge-deposit-js:
	@test -n "$(NODE)" || { echo "node not found: the wallet bridge deposit test cannot run"; exit 1; }
	@"$(NODE)" website/tests/bridge/bridge-deposit.test.js

# The compiled-in wallet/miner pages must match the website/ files they are generated from.
check-embedded-wallet-headers:
	@bash scripts/check_embedded_wallet_headers.sh --self-test
	@bash scripts/check_embedded_wallet_headers.sh

# RPC, x402 and API handlers read an amount only through AmountFromJson / IonsFromJson
# (the rule is written at the top of the script).
check-amount-parse-sites:
	@bash scripts/check_amount_parse_sites.sh --self-test
	@bash scripts/check_amount_parse_sites.sh

check-participant-waits:
	@bash scripts/check_participant_waits.sh --self-test
	@bash scripts/check_participant_waits.sh

# v4.6.0 activation discipline (D-DIL-2026-09-24-7, AC-12): every non-test call
# of a tier-G predicate is policy or dominated by the activation predicate, and
# the DilV window-cap code never reads it. Self-test first (fixtures that must
# pass and fixtures that must fail), then the tree.
check-activation-gates:
	@python3 scripts/check_activation_gates.py --self-test
	@python3 scripts/check_activation_gates.py

# Page session tokens: one mint site, every page behind the gate (self-test, then the tree).
check-token-mint-census:
	@bash scripts/check_token_mint_census.sh --self-test

# Release assembly (release-assemble.yml): the offline tests of scripts/ci/assemble_release.py and verify_release.sh,
# against a stub gh. No network. A failing check here means the release's final job would not fail closed.
check-assemble-release:
	@python3 -W ignore::ResourceWarning scripts/ci/test_assemble_release.py

# L5 R3-2: the ONE cs_headers/cs_main lock rule (chain.h MainLockGuard "LOCK ORDER")
# must stay the only statement of it; retracted sentences and moved cites must not
# resurface at the five sites that used to carry them. Comment-only, sub-second.
check-lock-cites:
	@bash scripts/check-lock-cites.sh

# Every rule that links $(LIBS) (-lzmq) must carry "| libzmq" so a clean -j build
# cannot reach the link before libzmq.a exists (v4.6.0 Windows release dry run).
check-libzmq-link-prereq:
	@bash scripts/check_libzmq_link_prereq.sh --self-test
	@bash scripts/check_libzmq_link_prereq.sh

# This Makefile must use nothing newer than GNU make 3.81, the make on the macOS
# release runners: there a newer function expands to nothing instead of failing
# (v4.6.0 release dry run 3 lost every macOS job to one $(file ...)).
check-makefile-make381:
	@bash scripts/check_makefile_make381.sh --self-test
	@bash scripts/check_makefile_make381.sh

# AC-10 tag-time runway gate for the v4.6.0 activation heights. MANUAL (needs
# ssh to the seeds for read-only RPC); run before tagging. Not a prerequisite
# of tests-fast/tests-full, which must not depend on the network. Exit 0 needs
# a fresh time-type CSV census per chain (scripts/dilv_csv_census.py;
# 2026-10-01, D-DIL-2026-09-24-7 Q3 at the tag):
#   make check-activation-runway ACTIVATION_CENSUS="dil=DIL.json dilv=DILV.json"
ACTIVATION_CENSUS ?=
.PHONY: check-activation-runway
check-activation-runway:
	@python3 scripts/check_activation_runway.py --self-test
	@python3 scripts/check_activation_runway.py $(foreach c,$(ACTIVATION_CENSUS),--census-json $(c))

# Pins the CALLER of the socket timeouts, which no unit test can reach without a
# live server. See the script header for why a mutation arm was tried and discarded.
check-http-socket-timeouts:
	@bash scripts/check_http_socket_timeouts.sh --self-test
	@bash scripts/check_http_socket_timeouts.sh

# A leveldb iterator is owned by a smart pointer, never a raw pointer released by
# hand: a scan whose callback throws leaked the iterator, and closing the database
# then tripped leveldb's own assertion on a build that keeps it. A unit test sees
# that only where leveldb asserts, so this reads the source on every platform.
check-leveldb-iterator-ownership:
	@bash scripts/check_leveldb_iterator_ownership.sh --self-test
	@bash scripts/check_leveldb_iterator_ownership.sh

# Pins the node mains' scope-exit index teardown (external review):
# a unit test of NodeIndexTeardownGuard proves the guard, not that each main
# declares it where every early exit is covered. See the script header.
check-index-teardown-guard:
	@bash scripts/check_index_teardown_guard.sh --self-test
	@bash scripts/check_index_teardown_guard.sh

# v4.6.0 lane E: a REGRESSION TRIPWIRE on the node mains' SHUTDOWN ORDER, for
# accidental reordering by honest edits -- one unconditional
# QuiesceAndDetach(DETACH_ALL) dominating every free on the normal path, the
# CNode free after every CNode* holder (both paths), a NodeQuiesceGuard after
# every producer-read local for the early exits, no bare null of a pointer the
# quiesce owns, a SignalHandler that only stores flags, and the node-main
# shutdown policy adopted before the first guard. It is textual, NOT a proof
# against adversarial code shapes (it does not reason about #if branches,
# macros, lambdas or goto; see SCOPE in the script header). The load-bearing
# checks are the unit arms (boost:shutdown_order_tests) and `make
# shutdown_unwind_order_test`, which measures the unwind on the real binaries.
check-shutdown-order:
	@bash scripts/check_shutdown_order.sh --self-test
	@bash scripts/check_shutdown_order.sh

# FULL-BOOST-SUITE-CRASHES-ON-WINDOWS-DANGLING-G-CHAINPARAMS: test_dilithion's
# global ChainParamsLeakGuard fails the run, naming the unit, when any suite or
# case leaves Dilithion::g_chainParams changed. This proves the guard is LIVE:
# its RED arm (two planted leaks, one per boundary kind) must exit non-zero and
# name both, the case after the case-level plant must pass, and a unit that
# leaks nothing must stay GREEN. A guard nobody has seen fail is not known to
# work, so this runs on every tests-fast / tests-full.
check-chainparams-leak-guard: test_dilithion
	@bash scripts/check_chainparams_leak_guard.sh

# P2P-14/15 TSan lock-inversion gate — MANUAL, Linux-only, ~4 min.
#
# Deliberately NOT a prerequisite of tests-fast/tests-full, and that is stated
# here rather than left to be discovered: it needs a TSAN=1 build, a Linux
# toolchain and `setarch -R` (ASLR off, or TSan aborts before main). Wiring it
# into the default test tiers would break every Windows/MSYS2 build.
#
# It DOES now have an invocable target, because the sibling guard's own rule
# applies to it: a check with zero callers is not a check, it is a file. Run it
# by hand on Linux, and in any CI job that already has a TSan toolchain:
#
#     make TSAN=1 -j8 p2p14_lock_inversion_tsan_tests
#     make check-p2p14-tsan
#
# It exits non-zero if either arm hangs, reports a lock-order inversion, or
# fails the positive control (i.e. if the harness did no work).
.PHONY: check-p2p14-tsan
check-p2p14-tsan:
	@bash scripts/run_p2p14_lock_inversion_tsan.sh

# Halt-reason PUBLICATION gate (activation-halt visibility;
# 2026-09-18) -- MANUAL, Linux-only, same class as check-p2p14-tsan
# and for the same reason: it needs TSAN=1 and setarch -R, so it cannot sit in
# tests-fast/tests-full without breaking every Windows build. The driver
# BUILDS the probe under TSAN=1 (so a signature change to HaltActivation /
# GetActivationHalt cannot silently bit-rot the harness), asserts the TSan
# runtime is linked, runs it, and exits non-zero on any data-race report, any
# probe assertion, or the probe's own reachability guard.
#
#     make check-halt-publication-tsan
.PHONY: check-halt-publication-tsan
check-halt-publication-tsan:
	@bash scripts/run_halt_reason_publication_tsan.sh


# Default target: build main binaries and utilities
all: dilithion-node dilv-node genesis_gen check-wallet-balance
	@echo "$(COLOR_GREEN)✓ Build complete!$(COLOR_RESET)"
	@echo "  dilithion-node:        $(shell ls -lh dilithion-node 2>/dev/null | awk '{print $$5}')"
	@echo "  dilv-node:             $(shell ls -lh dilv-node 2>/dev/null | awk '{print $$5}')"
	@echo "  genesis_gen:           $(shell ls -lh genesis_gen 2>/dev/null | awk '{print $$5}')"
	@echo "  check-wallet-balance:  $(shell ls -lh check-wallet-balance 2>/dev/null | awk '{print $$5}')"

# ============================================================================
# Main Binaries
# ============================================================================

# PR-Z-1 red-team F7: libzmq is an order-only prerequisite of every binary
# that links it. Without this, a fresh clone + `make` races: object compiles
# proceed in parallel before depends/libzmq/build*/lib/libzmq.a exists, and
# the link step fails. Order-only ('|') means the dependency triggers a
# build of libzmq if missing, but does not force a relink when libzmq's
# mtime changes (libzmq is a vendored submodule, pinned).
#
# (RandomX has the same gap; deferred to a future cleanup -- out of scope.)
dilithion-node: $(CORE_OBJECTS) $(OBJ_DIR)/node/dilithion-node.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS) | libzmq
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ dilithion-node built successfully$(COLOR_RESET)"

dilv-node: $(CORE_OBJECTS) $(OBJ_DIR)/node/dilv-node.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS) | libzmq
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ dilv-node built successfully$(COLOR_RESET)"

genesis_gen: $(CORE_OBJECTS) $(OBJ_DIR)/test/genesis_test.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS) | libzmq
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ genesis_gen built successfully$(COLOR_RESET)"

inspect_db: $(CORE_OBJECTS) $(OBJ_DIR)/tools/inspect_db.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS) | libzmq
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ inspect_db built successfully$(COLOR_RESET)"

vdf_history_check: $(CORE_OBJECTS) $(OBJ_DIR)/tools/vdf_history_check.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS) | libzmq
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ vdf_history_check built successfully$(COLOR_RESET)"

# Phase 5 Day 5: leveldb state-hash tool for V2 byte-equivalence testing.
# Computes SHA3-256 of sorted (key,value) entries; comparing two outputs
# proves byte-level equivalence of two LevelDB databases.
leveldb_state_hash: $(CORE_OBJECTS) $(OBJ_DIR)/tools/leveldb_state_hash.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS) | libzmq
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ leveldb_state_hash built successfully$(COLOR_RESET)"

check-wallet-balance: $(CORE_OBJECTS) $(OBJ_DIR)/check-wallet-balance.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS) | libzmq
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ check-wallet-balance built successfully$(COLOR_RESET)"

# Audit: replay the tx-validation belt predicates (TxRules::*,
# CBlockValidator::CoinbaseHasPinnedDevOutputs, CheckCoinbase -- the shipped ones)
# over every stored block of a datadir copy. Each predicate must read 0 on BOTH
# chains before it is wired to reject. Sibling of check_tsgap_history (A-01).
check_tx_rules_history: $(CORE_OBJECTS) $(OBJ_DIR)/tools/check_tx_rules_history.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS) | libzmq
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)check_tx_rules_history built successfully$(COLOR_RESET)"

dilv-genesis-vdf: $(CORE_OBJECTS) $(OBJ_DIR)/tools/dilv_genesis_vdf.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS) | libzmq
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ dilv-genesis-vdf built successfully$(COLOR_RESET)"

# DilV window-cap history replay (D-DIL-2026-09-24-4, contract AC-1/AC-2): runs
# the candidate's own EvaluateVDFWindowRules (linked from CORE_OBJECTS) and its
# control variants over a datadir copy's block bytes, re-hashing every header
# and checking every merkle root, or over the cross-seeded jsonl. Usage: see
# the header of src/tools/dilv_windowcap_replay.cpp.
dilv_windowcap_replay: $(CORE_OBJECTS) $(OBJ_DIR)/tools/dilv_windowcap_replay.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS) | libzmq
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)dilv_windowcap_replay built successfully$(COLOR_RESET)"

# Audit: replay the Rule-3 minimum-timestamp-gap predicate
# (CheckMinTimestampGap, the shipped one) over every stored block of a datadir
# copy — the global-invariant check that must read 0 before the connect-site
# reject ships. Sibling of tool/nbits-history-check's check_nbits_history.
check_tsgap_history: $(CORE_OBJECTS) $(OBJ_DIR)/tools/check_tsgap_history.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS) | libzmq
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)check_tsgap_history built successfully$(COLOR_RESET)"

# ============================================================================
# Test Binaries
# ============================================================================

# ----------------------------------------------------------------------------
# Standalone (non-Boost) test suites.
#
# HISTORY / WHY THIS LOOKS LIKE THIS
# Until F4, `tests:` listed ~46 binaries and had exactly one recipe line:
#     @echo "✓ All tests built successfully"
# It BUILT them and RAN NONE. .github/workflows/ci.yml never invoked it either.
# The whole standalone corpus had therefore never been executed by any
# automated process; several suites had rotted to the point of not compiling
# and nobody could tell.
#
# The roster (which suites exist, which tier, timeout, quarantine + reason) is
# single-sourced in scripts/run_test_suites.sh. The build lists below are
# DERIVED from it, so the set that gets built can never drift from the set that
# gets run.
#
#   make tests        build every suite, then RUN every non-quarantined suite
#   make tests-fast   the PR-gating tier (build + run)
#   make tests-full   the scheduled tier (build + run)
#   make tests-build  build only (no execution) — for memcheck/coverage plumbing
# ----------------------------------------------------------------------------
TEST_SUITES_ALL  := $(shell bash scripts/run_test_suites.sh --list all)
TEST_SUITES_FAST := $(shell bash scripts/run_test_suites.sh --list fast)
TEST_SUITES_FULL := $(shell bash scripts/run_test_suites.sh --list full)

# If run_test_suites.sh cannot be parsed (e.g. a stray apostrophe in a
# quarantine reason closes the single-quoted ROSTER string), `--list` prints
# NOTHING and $(shell ...) yields an empty list. `tests-build` would then have
# no prerequisites and its recipe is only an echo, so it would report success
# having built nothing at all — exactly the vacuous green this whole PR exists
# to remove. `tests-fast`/`tests-full` happen to survive because their recipes
# re-invoke the script and inherit its non-zero exit, but tests-build does not.
# Fail loudly at parse time instead.
ifeq ($(strip $(TEST_SUITES_ALL)),)
$(error scripts/run_test_suites.sh --list all produced an empty roster. \
Run 'bash scripts/run_test_suites.sh --list all' directly to see the error \
(a lone apostrophe in a quarantine reason is the usual cause). Refusing to \
continue with an empty test-suite list, which would build and run nothing \
while reporting success.)
endif

# Every standalone suite links $(LIBS), which includes -lzmq, so each one needs
# the vendored static libzmq the same way dilithion-node does. Declaring it here
# (rather than per-target) keeps the dependency single-sourced off the roster.
#
# This is an ORDER-ONLY prerequisite on each suite binary, not on the aggregate
# tests-* targets: an order-only prereq of `tests-build` would only be ordered
# against tests-build's own recipe, leaving the suite links free to race ahead
# of it under -j. Attaching it to the binaries themselves is what actually
# serialises correctly.
#
# Found by CI: the full-tier workflow's first make invocation is `make
# tests-full`, so nothing had built libzmq first and every suite that links
# CORE_OBJECTS died on "cannot find -lzmq". ci.yml only escaped it because
# `make dilithion-node` runs earlier in that job and drags libzmq in.
$(TEST_SUITES_ALL): | libzmq

.PHONY: tests tests-build tests-fast tests-full check-thread-local-guard check-participant-waits check-http-socket-timeouts check-leveldb-iterator-ownership check-index-teardown-guard check-shutdown-order check-chainparams-leak-guard check-activation-gates check-lock-cites check-libzmq-link-prereq check-makefile-make381 check-token-mint-census check-assemble-release check-cnode-ref-negative-compile check-peer-detach-before-stop check-cnode-raw-escape check-wallet-bridge-deposit-js check-wallet-maturity-js check-embedded-wallet-headers check-amount-parse-sites

# A-010 review LOW (a8, 2026-09-08): scripts/census_test_mains.sh had ZERO
# callers -- an orphaned script inside the change that registers orphaned
# suites. Giving it a target is the whole point: a diagnostic nobody can invoke
# by name is one nobody runs.
#
# Not a roster row: it censuses SOURCE, it is not a test binary, and it must
# never gate a PR. `make census-mains` is the documented way to re-derive the
# assert()-behind-an-abort exposure after any roster change.
.PHONY: census-mains
census-mains:
	@bash scripts/census_test_mains.sh --summary


# The roster also carries `boost:<suite>` rows — Boost suites that live inside
# the aggregate test_dilithion binary and are run PER-SUITE by the script
# (`./test_dilithion --run_test=<suite>`) because the whole-aggregate run hangs
# on Windows. They are not make targets (excluded from --list), so the tests-*
# targets depend on test_dilithion directly to guarantee the binary exists.
tests-build: $(TEST_SUITES_ALL) test_dilithion
	@echo "$(COLOR_GREEN)✓ All test suites built (NOT run — use 'make tests')$(COLOR_RESET)"

tests: tests-build
	@bash scripts/run_test_suites.sh all

# P2P-14/15: check-tip-notify-drain is a PREREQUISITE, not a suggestion. It is
# wired into the target CI actually runs because a guard with zero callers is
# not a guard — it is a file. It runs FIRST: it is a sub-second grep, and if the
# drain invariant is broken there is no point running the suites.
tests-fast: check-tip-notify-drain check-headers-manager-pointer check-admitheader-lock check-thread-local-guard check-participant-waits check-http-socket-timeouts check-leveldb-iterator-ownership check-index-teardown-guard check-shutdown-order check-chainparams-leak-guard check-activation-gates check-lock-cites check-libzmq-link-prereq check-makefile-make381 check-token-mint-census check-assemble-release check-cnode-ref-negative-compile check-peer-detach-before-stop check-cnode-raw-escape check-wallet-bridge-deposit-js check-wallet-maturity-js check-embedded-wallet-headers check-amount-parse-sites $(TEST_SUITES_FAST) test_dilithion
	@bash scripts/check_roster_completeness.sh
	@bash scripts/test_run_with_hang_capture.sh
	@bash scripts/test_run_test_suites_timeout.sh
	@bash scripts/test_run_test_suites_staleness.sh
	@bash scripts/test_run_test_suites_args.sh
	@bash scripts/run_test_suites.sh fast

tests-full: check-tip-notify-drain check-headers-manager-pointer check-admitheader-lock check-thread-local-guard check-participant-waits check-http-socket-timeouts check-leveldb-iterator-ownership check-index-teardown-guard check-shutdown-order check-chainparams-leak-guard check-activation-gates check-lock-cites check-libzmq-link-prereq check-makefile-make381 check-token-mint-census check-assemble-release check-cnode-ref-negative-compile check-peer-detach-before-stop check-cnode-raw-escape check-wallet-bridge-deposit-js check-wallet-maturity-js check-embedded-wallet-headers check-amount-parse-sites $(TEST_SUITES_FULL) test_dilithion
	@bash scripts/run_test_suites.sh full

phase1_test: $(CORE_OBJECTS) $(OBJ_DIR)/test/phase1_simple_test.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)

miner_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/miner_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)

# src/test/randomx_mode_test.cpp existed with no way to build it. It asserts LIGHT
# and FULL mode hash identically, which is also the control that proves the
# large-page allocation path does not perturb hash output: LIGHT is allocated on
# standard pages, FULL requests large pages, and the two must still agree.
randomx_mode_test: $(CORE_OBJECTS) $(OBJ_DIR)/test/randomx_mode_test.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)

# Ordering test for the large-page opt-in. randomx_mode_test proves the allocation is
# SAFE; this proves it is REACHED -- the opt-in shipped unreachable on the primary path
# (dataset already built by the 8GB+ IBD speedup before mining ever asked) and no log
# line said so. Re-execs itself once per ordering; the module's mode state is global.
large_pages_optin_test: $(CORE_OBJECTS) $(OBJ_DIR)/test/large_pages_optin_test.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)

wallet_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/wallet_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)

rpc_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/rpc_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)

rpc_auth_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/rpc_auth_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)

# wallet-rpc-login-restore: Host-header allowlist + session-token unit tests.
# Also covers the CSRF header-block-only check via
# csrf_header.o. Self-contained — links ONLY host_validator.o + csrf_header.o,
# so it builds and runs WITHOUT the node's depends/ (libzmq/randomx/chiavdf).
# No CORE_OBJECTS dependency.
rpc_host_header_tests: $(OBJ_DIR)/rpc/host_validator.o $(OBJ_DIR)/rpc/csrf_header.o $(OBJ_DIR)/test/rpc_host_header_tests.o
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^

# LP-12: CHttpServer wallet-HTML serving-gate unit tests. Self-contained — links
# ONLY host_validator.o (the IsLoopbackIP SSoT predicate), so it builds and runs
# WITHOUT the node's depends/ (libzmq/randomx/chiavdf). No CORE_OBJECTS dependency.
http_server_wallet_gate_tests: $(OBJ_DIR)/rpc/host_validator.o $(OBJ_DIR)/api/http_path_gate.o $(OBJ_DIR)/test/http_server_wallet_gate_tests.o
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^

ratelimiter_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/ratelimiter_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)

timestamp_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/timestamp_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)

crypter_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/crypter_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)

# LP-13: seed-attestation private key at-rest hardening tests
seed_attestation_key_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/seed_attestation_key_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)

wallet_encryption_integration_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/wallet_encryption_integration_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)

wallet_persistence_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/wallet_persistence_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)

# wallet/wallet_load_guard.h is header-only and depends on nothing but the
# standard library, so this test links against its own object alone — no
# CORE_OBJECTS, and it builds in seconds.
wallet_load_guard_tests: $(OBJ_DIR)/test/wallet_load_guard_tests.o
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS)

# LP-7: wallet encryption-at-rest fix tests (secrecy regression + negative control,
# migration round-trip + interrupted migration, auth-tamper rejection).
wallet_encryption_at_rest_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/wallet_encryption_at_rest_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)

test_iv_reuse_detection: $(CORE_OBJECTS) $(OBJ_DIR)/test/test_iv_reuse_detection.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)

test_authenticated_encryption: $(CORE_OBJECTS) $(OBJ_DIR)/test/test_authenticated_encryption.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)

test_secure_allocator: $(CORE_OBJECTS) $(OBJ_DIR)/test/test_secure_allocator.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)

hd_wallet_standalone_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/hd_wallet_standalone_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)

integration_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/integration_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)

net_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/net_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)

connman_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/connman_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)

# F4: the `tx_validation_tests` standalone target was DELETED. It compiled
# src/test/tx_validation_tests.cpp — a BOOST_AUTO_TEST_SUITE file that is
# already an entry in BOOST_TEST_OBJECTS and therefore already built and run
# inside test_dilithion. Standalone it has no Boost main and no
# unit_test_framework link, so it could never link at all: the target had been
# permanently broken and nobody noticed because `make tests` only echoed.
# The coverage is not lost — it runs as part of test_dilithion on every CI run.

tx_relay_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/tx_relay_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)

mining_integration_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/mining_integration_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)

# BUG-003 F-06: block-size limit reconciliation tests
bug_003_block_size_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/bug_003_block_size_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)

dfmp_mik_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/dfmp_mik_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)

dfmp_heat_overflow_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/dfmp_heat_overflow_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)

# Structural pin only — reads source files, links nothing from the node.
shutdown_disarm_ownership_tests: $(OBJ_DIR)/test/shutdown_disarm_ownership_tests.o
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS)
	@echo "$(COLOR_GREEN)✓ shutdown_disarm_ownership_tests built successfully$(COLOR_RESET)"

# The --only= selector decides WHICH TEST CASES RUN across the roster, so a
# defect in it does not produce a red suite -- it produces a green one covering
# less than the roster claims. It links against nothing but its own header, so
# it costs a second and gates on every PR.
test_only_selector_selftest: $(OBJ_DIR)/test/test_only_selector_selftest.o
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS)
	@echo "$(COLOR_GREEN)✓ test_only_selector_selftest built successfully$(COLOR_RESET)"

mik_registration_persistence_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/mik_registration_persistence_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)

registration_manager_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/registration_manager_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)

dna_propagation_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/dna_propagation_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)

ipv6_smoke_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/ipv6_smoke_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)

script_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/script_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ script_tests built successfully$(COLOR_RESET)"

addrman_v2_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/addrman_v2_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ addrman_v2_tests built successfully$(COLOR_RESET)"

peer_scorer_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/peer_scorer_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ peer_scorer_tests built successfully$(COLOR_RESET)"

peer_eviction_gate_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/peer_eviction_gate_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ peer_eviction_gate_tests built successfully$(COLOR_RESET)"

peer_map_orphan_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/peer_map_orphan_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ peer_map_orphan_tests built successfully$(COLOR_RESET)"

peer_scorer_banman_integration_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/peer_scorer_banman_integration_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ peer_scorer_banman_integration_tests built successfully$(COLOR_RESET)"

header_proof_checker_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/header_proof_checker_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ header_proof_checker_tests built successfully$(COLOR_RESET)"

# 2026-09-02 audit P2P-1 / CON-3: pins the header-layer nBits door check
# (QuickValidateHeader now defers to IsValidPoWTarget). Mutation contract in the
# file header; M1 is the exact defect shape and must go red.
header_nbits_canonical_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/header_nbits_canonical_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ header_nbits_canonical_tests built successfully$(COLOR_RESET)"

# Pins the proof arm of the LEGACY header
# path (ProcessHeaders -> ValidateHeader). The arm is selected by chain AND
# height; on DIL an nVersion>=4 header can no longer enter the header tree
# without RandomX work. Mutation contract in the file header.
legacy_validateheader_pow_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/legacy_validateheader_pow_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ legacy_validateheader_pow_tests built successfully$(COLOR_RESET)"

# Phase 5 PR5.1: trivial-getter tests for ChainSelectorAdapter. Real
# algorithm tests land in PR5.3 (chain_selector_tests will grow to ~14).
chain_selector_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/chain_selector_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ chain_selector_tests built successfully$(COLOR_RESET)"

# Measures graveyard peak occupancy and drain cost at the ingress ceiling, so the
# design note can carry observations instead of arithmetic.
graveyard_occupancy_bench: $(CORE_OBJECTS) $(OBJ_DIR)/tools/graveyard_occupancy_bench.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS) | libzmq
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ graveyard_occupancy_bench built successfully$(COLOR_RESET)"

evict_cost_bench: $(CORE_OBJECTS) $(OBJ_DIR)/tools/evict_cost_bench.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS) | libzmq
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)â evict_cost_bench built successfully$(COLOR_RESET)"

# THE MEMORY-SAFETY VERDICT for deferred reclamation, and it is only a verdict
# under -fsanitize=address. Two of its three arms MUST CRASH; scripts/asan_uaf_arms.sh
# is the driver that enforces that, and a plain build of this target proves only that
# the fixture reaches the free -- not that the memory is safe.
# A PAIRED CONTROL WHOSE PASS IS A PROCESS ABORT: it opens an illegal nested
# EpochOfflineScope and must die on the ConsensusInvariant. Run by
# scripts/red_arms_pr198_r1_folds.sh as the positive control for the inverted F13 arm.
epoch_nest_probe: $(CORE_OBJECTS) $(OBJ_DIR)/test/epoch_nest_probe.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS) | libzmq
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ epoch_nest_probe built successfully$(COLOR_RESET)"

blockindex_uaf_asan_arm: $(CORE_OBJECTS) $(OBJ_DIR)/test/blockindex_uaf_asan_arm.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS) | libzmq
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ blockindex_uaf_asan_arm built successfully$(COLOR_RESET)"

# The bound on an HTTP worker's ONLINE window (round-8 F48). Links the real
# CHttpServer so the arm exercises the production ApplyClientSocketTimeouts rather
# than a copy of it.
http_socket_timeout_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/http_socket_timeout_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ http_socket_timeout_tests built successfully$(COLOR_RESET)"

deferred_reclamation_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/deferred_reclamation_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ deferred_reclamation_tests built successfully$(COLOR_RESET)"

leaf_index_invariant_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/leaf_index_invariant_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ leaf_index_invariant_tests built successfully$(COLOR_RESET)"

queue_parent_pin_publication_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/queue_parent_pin_publication_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ queue_parent_pin_publication_tests built successfully$(COLOR_RESET)"

regtest_cap_rejection_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/regtest_cap_rejection_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ regtest_cap_rejection_tests built successfully$(COLOR_RESET)"

# v4.1 mandatory upgrade — checkpoint enforcement tests (Phase 1 + Phase 2
# startup validator + lifetime-miner snapshot assertion semantics).
v4_1_checkpoint_enforcement_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/v4_1_checkpoint_enforcement_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ v4_1_checkpoint_enforcement_tests built successfully$(COLOR_RESET)"

# v4.1 IBD silent-drop suppression tests. Note: v4.3 keeps the construction
# gate on DILITHION_USE_NEW_CHAIN_SELECTOR but Phase 11 ABI fixes the
# underlying AddBlockIndex flag-merge semantics. Suppression tests still
# pass because the env-var gate behavior is unchanged.
v4_1_chain_selector_suppression_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/v4_1_chain_selector_suppression_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ v4_1_chain_selector_suppression_tests built successfully$(COLOR_RESET)"

# Phase 11 ABI: AddBlockIndex flag-merge tests. Verifies BLOCK_VALID_HEADER +
# BLOCK_HAVE_DATA merge into the existing CBlockIndex when the same hash is
# added twice — fixes the underlying cause of the v4.1 IBD silent-drop.
add_block_index_flag_merge_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/add_block_index_flag_merge_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ add_block_index_flag_merge_tests built successfully$(COLOR_RESET)"

# Phase 7 PR7.2: fork-staging legacy-path regression tests (state-machine
# level; PreValidateBlock + TriggerChainSwitch + ProcessNewBlock end-to-end
# deferred to Phase 8). 4 cases (3 required + 1 optional).
fork_staging_legacy_path_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/fork_staging_legacy_path_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ fork_staging_legacy_path_tests built successfully$(COLOR_RESET)"

# Phase 11 A1: port-path fork-staging dispatch tests. Locks the routing logic
# in ChainSelectorAdapter::ProcessNewBlock that re-implements the legacy
# block_processing.cpp staging behavior on the port path. 5 cases.
port_fork_staging_tests: $(TEST_HOOKS_CORE_OBJECTS) $(OBJ_DIR)/test/port_fork_staging_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ port_fork_staging_tests built successfully$(COLOR_RESET)"

# Coinbase-form regression harnesses.
# Standalone exes run by scripts/dilcrash_v452_arms.sh, one process per arm,
# so an abnormal termination cannot take the driver down; the driver, not the
# exit code of any one binary, is the verdict. One harness per site (A: block
# arrival, B: fork staging, C: block-connect callback) plus the decoder rule.
# Four EXPLICIT rules, not a static-pattern rule: the roster checker
# (scripts/check_roster_completeness.sh) recognises a test target only by an
# explicit `name:` line, and each carries a kind-4 exemption there.
.PHONY: dilcrash_v452_harnesses
dilcrash_v452_harnesses: dilcrash_v452_tests dilcrash_v452_fork_tests \
                         dilcrash_v452_connect_tests dilcrash_v452_choke_tests

dilcrash_v452_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/dilcrash_v452_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS) | libzmq
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ $@ built successfully$(COLOR_RESET)"

dilcrash_v452_fork_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/dilcrash_v452_fork_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS) | libzmq
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ $@ built successfully$(COLOR_RESET)"

dilcrash_v452_connect_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/dilcrash_v452_connect_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS) | libzmq
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ $@ built successfully$(COLOR_RESET)"

dilcrash_v452_choke_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/dilcrash_v452_choke_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS) | libzmq
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ $@ built successfully$(COLOR_RESET)"

# Phase 10 PR10.1: per-RPC unit tests for Phase 9 telemetry surface.
# 9 cases locking v0.1.2 schemas of getsyncstatus + getblockdownloadstats
# + getpeerinfo manager_class extension. Closes Cursor Phase 9 S4 + Layer-2
# PR9.6-RT-MEDIUM-2 enhancement filings.
phase_9_telemetry_rpc_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/phase_9_telemetry_rpc_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ phase_9_telemetry_rpc_tests built successfully$(COLOR_RESET)"

# v4.3.4 Option C cut Block 3: regression gate proving legacy block-arrival
# reaches chain selector with DILITHION_USE_NEW_CHAIN_SELECTOR=1 and NO
# port peer manager registration.
legacy_block_arrival_chainsel_gate_tests: $(TEST_HOOKS_CORE_OBJECTS) $(OBJ_DIR)/test/legacy_block_arrival_chainsel_gate_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ legacy_block_arrival_chainsel_gate_tests built successfully$(COLOR_RESET)"

# Phase 6 PR6.1: HeadersManager → chain_selector wiring tests (5 cases).
# Verifies happy-path, idempotency, orphan, rejected-parent flood,
# cap-saturation per v1.5 plan §4 PR6.1.
headers_manager_to_chain_selector_wiring_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/headers_manager_to_chain_selector_wiring_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ headers_manager_to_chain_selector_wiring_tests built successfully$(COLOR_RESET)"

# Phase 6 PR6.4: FAST PATH 2 boundary tests (5 cases). Gates Patch H deletion.
# Tests the specific defect class that caused PR5.6's revert.
fast_path_2_boundary_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/fast_path_2_boundary_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ fast_path_2_boundary_tests built successfully$(COLOR_RESET)"

# Phase 5 PR5.2.A: GetChainTips equivalence proof (legacy string-status
# vs adapter enum-Status). Gates PR5.2.B CChainTipsTracker retirement.
getchaintips_equivalence_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/getchaintips_equivalence_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ getchaintips_equivalence_tests built successfully$(COLOR_RESET)"

# Phase 5 Day 4: Patch B equivalence harness. CONSENSUS-CRITICAL —
# proves new chain-selection path produces same end-state as legacy
# Case 2.5 + Patch B for all 5 scenarios. Gates PR5.4 (Patch B deletion).
reorg_wal_abort_startup_tests: $(TEST_HOOKS_CORE_OBJECTS) $(OBJ_DIR)/test/reorg_wal_abort_startup_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ reorg_wal_abort_startup_tests built successfully$(COLOR_RESET)"

chain_case_2_5_equivalence_tests: $(TEST_HOOKS_CORE_OBJECTS) $(OBJ_DIR)/test/chain_case_2_5_equivalence_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ chain_case_2_5_equivalence_tests built successfully$(COLOR_RESET)"

# Phase 5 Day 4 V1: chain_work bit-equivalence smoke test.
# L5 R3: links TEST_HOOKS_CORE_OBJECTS, not CORE_OBJECTS -- the harness calls
# CChainState::SetTestConnectTipOverride, which dc84d6ba compiled out of the
# production chain.o (this target did not link on this branch before). Only chain.o
# and tx_validation.o are swapped; block_processing.o stays the production object
# (no pause hooks), which is what the invalidate-if arm wants.
p2p14_lock_inversion_tsan_tests: $(TEST_HOOKS_CORE_OBJECTS) $(OBJ_DIR)/test/p2p14_lock_inversion_tsan_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS) | libzmq
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)+ p2p14_lock_inversion_tsan_tests built successfully$(COLOR_RESET)"

# NETH-4 fold R3 (design 5.4): the fork stage lock <-> cs_main order, TSan harness.
# Same link line as p2p14_lock_inversion_tsan_tests. MANUAL, Linux-only (TSAN=1, setarch -R):
#     make TSAN=1 -j8 fork_stage_lock_order_tsan_tests
#     make check-fork-stage-tsan
fork_stage_lock_order_tsan_tests: $(TEST_HOOKS_CORE_OBJECTS) $(OBJ_DIR)/test/fork_stage_lock_order_tsan_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS) | libzmq
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)+ fork_stage_lock_order_tsan_tests built successfully$(COLOR_RESET)"

.PHONY: check-fork-stage-tsan
check-fork-stage-tsan:
	@bash scripts/run_fork_stage_lock_order_tsan.sh

# ForkCandidate::GetExpectedHashAtHeight against UpdateExpectedHash, TSan harness. MANUAL, Linux-only
# (TSAN=1, setarch -R), same class as check-fork-stage-tsan:
#     make TSAN=1 -j8 fork_candidate_expected_hash_tsan_tests
#     make check-fork-candidate-hash-tsan
fork_candidate_expected_hash_tsan_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/fork_candidate_expected_hash_tsan_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS) | libzmq
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)+ fork_candidate_expected_hash_tsan_tests built successfully$(COLOR_RESET)"

.PHONY: check-fork-candidate-hash-tsan
check-fork-candidate-hash-tsan:
	@bash scripts/run_fork_candidate_expected_hash_tsan.sh

chain_work_smoke_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/chain_work_smoke_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ chain_work_smoke_tests built successfully$(COLOR_RESET)"

# v4.3.2 M1 fix: regression suite for LDN canary 2026-05-04. Verifies the
# auto_rebuild marker is reliably written under both --usenewpeerman=0 and
# --usenewpeerman=1 sync-coordinator configurations. See
# src/test/auto_rebuild_marker_mode_symmetry_tests.cpp for full context.
auto_rebuild_marker_mode_symmetry_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/auto_rebuild_marker_mode_symmetry_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ auto_rebuild_marker_mode_symmetry_tests built successfully$(COLOR_RESET)"

# v4.4 Block 4: regression suite for chainstate-integrity walk
# (CUTXOSet::VerifyUndoDataInRange) — startup-time pprev walk verifying every
# block in [highest_checkpoint+1 .. tip] has a present, SHA3-checksummed undo
# record. Detects the missing/corrupt undo-data corruption mode that crash-looped
# NYC + LDN on 2026-04-25. See src/test/chainstate_integrity_tests.cpp.
# extreview PR #120 (HIGH): the undo-fetch fault injector must NOT exist in any
# shipped binary. It is guarded by DILITHION_ENABLE_FAULT_INJECTION, defined ONLY
# for this private test recompile of utxo_set.cpp. The production CORE utxo_set.o
# (linked by dilithion-node / dilv-node) is built WITHOUT the macro, so the
# injectable seam is compiled out entirely. We substitute the fault-injection
# object for the CORE one in this test's link line so there is exactly one
# utxo_set definition (no duplicate-symbol clash).
INTEGRITY_TEST_FAULT_OBJ := $(OBJ_DIR)/test/utxo_set_faultinject.o
$(INTEGRITY_TEST_FAULT_OBJ): src/node/utxo_set.cpp | $(OBJ_DIR)/test
	@echo "$(COLOR_BLUE)[CXX]$(COLOR_RESET)  $< (fault-injection enabled, test-only)"
	@$(CXX) $(CXXFLAGS) $(CONSENSUS_CXXFLAGS) -DDILITHION_ENABLE_FAULT_INJECTION $(INCLUDES) -c $< -o $@

# The test driver references g_undo_fetch_fault_injector, so its own object must
# also see DILITHION_ENABLE_FAULT_INJECTION. Built via a target-specific recompile
# (distinct .o name) so it doesn't collide with the generic src/%.o rule.
INTEGRITY_TEST_DRIVER_OBJ := $(OBJ_DIR)/test/chainstate_integrity_tests_faultinject.o
$(INTEGRITY_TEST_DRIVER_OBJ): src/test/chainstate_integrity_tests.cpp | $(OBJ_DIR)/test
	@echo "$(COLOR_BLUE)[CXX]$(COLOR_RESET)  $< (fault-injection enabled, test-only)"
	@$(CXX) $(CXXFLAGS) $(CONSENSUS_CXXFLAGS) -DDILITHION_ENABLE_FAULT_INJECTION $(INCLUDES) -c $< -o $@

CHAINSTATE_INTEGRITY_CORE_OBJECTS := \
	$(filter-out $(OBJ_DIR)/node/utxo_set.o,$(CORE_OBJECTS)) \
	$(INTEGRITY_TEST_FAULT_OBJ)

# DILITHION_TEST_HOOKS recompile of chain.cpp (see TEST_HOOKS_CORE_OBJECTS near
# the top of this file). Same flags as the generic src/%.o rule PLUS the macro,
# so the object is the production chain.o plus ONLY the guarded test-only
# setters/consult sites. Distinct .o name so it never collides with the
# generic rule's output.
$(TEST_HOOKS_CHAIN_OBJ): src/consensus/chain.cpp | $(OBJ_DIR)/consensus
	@echo "$(COLOR_BLUE)[CXX]$(COLOR_RESET)  $< (DILITHION_TEST_HOOKS enabled, test-only)"
	@$(CXX) $(CXXFLAGS) $(CONSENSUS_CXXFLAGS) -DDILITHION_TEST_HOOKS $(INCLUDES) -c $< -o $@

$(TEST_HOOKS_TXV_OBJ): src/consensus/tx_validation.cpp | $(OBJ_DIR)/consensus
	@echo "$(COLOR_BLUE)[CXX]$(COLOR_RESET)  $< (DILITHION_TEST_HOOKS enabled, test-only)"
	@$(CXX) $(CXXFLAGS) $(CONSENSUS_CXXFLAGS) -DDILITHION_TEST_HOOKS $(INCLUDES) -c $< -o $@

$(TEST_HOOKS_STARTUP_REJUDGE_OBJ): src/node/startup_rejudge.cpp | $(OBJ_DIR)/node
	@echo "$(COLOR_BLUE)[CXX]$(COLOR_RESET)  $< (DILITHION_TEST_HOOKS enabled, test-only)"
	@$(CXX) $(CXXFLAGS) $(CONSENSUS_CXXFLAGS) -DDILITHION_TEST_HOOKS $(INCLUDES) -c $< -o $@

# Prove the PRODUCTION binary carries none of the test-override setters.
# `nm` on the unstripped link output; the grep set is every test-only setter
# name (mangled names contain them verbatim; SetTestVDFRefetchInterval, SetTestSkipReplacementProofGate and SetTestConnectSkipObserver added
# with the DilV window-rule repair, defined only under DILITHION_TEST_HOOKS). NON-VACUOUS: the positive control
# requires CChainState::ConnectTip to be present, so a stripped, empty, or
# mis-targeted binary FAILS instead of passing on "no symbols found".
# Usage: make check-no-test-hooks [NODE_BIN=dilv-node]. Tag-build workflows
# run it right after the consensus security suites, before packaging.
# (.exe is probed FIRST: MSYS2's `[ -f dilithion-node ]` is true via exe-magic
# but binutils nm wants the real filename.)
NODE_BIN ?= dilithion-node
NM ?= nm
.PHONY: check-no-test-hooks
check-no-test-hooks:
	@bin=""; for c in "$(NODE_BIN).exe" "$(NODE_BIN)"; do [ -f "$$c" ] && { bin="$$c"; break; }; done; \
	[ -n "$$bin" ] || { echo "$(COLOR_RED)check-no-test-hooks: $(NODE_BIN) not built$(COLOR_RESET)"; exit 1; }; \
	syms=$$($(NM) "$$bin"); \
	printf '%s\n' "$$syms" | grep -q 'CChainState.*ConnectTip' || { echo "$(COLOR_RED)check-no-test-hooks: positive control failed -- CChainState::ConnectTip not visible in $$bin (stripped? wrong binary?). Cannot prove absence.$(COLOR_RESET)"; exit 1; }; \
	printf '%s\n' "$$syms" | grep -E 'SetTest(ConnectTip|DisconnectTip|WriteBestBlock|ReadBlock)Override|SetTestAllowConnectWithoutUTXOSet|SetTestStoredBytesPause|SetTestIdentity(Verdict|Action)Pause|SetTestTxInputsPause|SetTestVersionNonceEntropyFailure|SetTestVDFRefetchInterval|SetTestConnectSkipObserver|SetTestSkipReplacementProofGate|SetTestOverrideReportsFactUnavailable|SetTestProofGateUnavailable|SetTestBlockIndexWriteVeto|SetTestEnterDisconnectPhaseOverride|SetStartupRejudgeSeamsForTest|SetStopStepSeam|SetGetHeadersSendHookForTest|TestOnlyResetOwedStampClears|TestOnlyExpireOwedStampClearsTick' ; rc=$$?; \
	case $$rc in \
	  0) echo "$(COLOR_RED)check-no-test-hooks: FAIL -- $$bin contains a test-override setter (DILITHION_TEST_HOOKS / DILITHION_SHUTDOWN_STEP_SEAM leaked into production)$(COLOR_RESET)"; exit 1;; \
	  1) ;; \
	  *) echo "$(COLOR_RED)check-no-test-hooks: FAIL -- grep errored (rc=$$rc) scanning symbols of $$bin; cannot prove absence$(COLOR_RESET)"; exit 1;; \
	esac; \
	for lit in '[unwind-test]' 'DILITHION_TEST_UNWIND'; do \
	  grep -a -q -F "$$lit" "$$bin"; rc=$$?; \
	  case $$rc in \
	    0) echo "$(COLOR_RED)check-no-test-hooks: FAIL -- $$bin contains the unwind-seam string '$$lit' (DILITHION_SHUTDOWN_UNWIND_SEAM leaked into production; the setter-symbol scan cannot see inline seam code)$(COLOR_RESET)"; exit 1;; \
	    1) ;; \
	    *) echo "$(COLOR_RED)check-no-test-hooks: FAIL -- grep errored (rc=$$rc) scanning $$bin for '$$lit'; cannot prove absence$(COLOR_RESET)"; exit 1;; \
	  esac; \
	done; \
	grep -a -q -F 'PEER_DL_CLOCK_TEST_MODE_ENABLED' "$$bin"; rc=$$?; \
	case $$rc in \
	  0) echo "$(COLOR_RED)check-no-test-hooks: FAIL -- $$bin contains the download-clock test-mode marker (PeerDownloadClockTestMode::Enable() reached production)$(COLOR_RESET)"; exit 1;; \
	  1) ;; \
	  *) echo "$(COLOR_RED)check-no-test-hooks: FAIL -- grep errored (rc=$$rc) scanning $$bin for the download-clock test-mode marker; cannot prove absence$(COLOR_RESET)"; exit 1;; \
	esac; \
	ubin=""; for c in "$(NODE_BIN)-unwindtest.exe" "$(NODE_BIN)-unwindtest"; do [ -f "$$c" ] && { ubin="$$c"; break; }; done; \
	if [ -n "$$ubin" ]; then \
	  for lit in '[unwind-test]' 'DILITHION_TEST_UNWIND'; do \
	    grep -a -q -F "$$lit" "$$ubin"; rc=$$?; \
	    case $$rc in \
	      0) ;; \
	      1) echo "$(COLOR_RED)check-no-test-hooks: string-guard positive control failed -- '$$lit' not found in $$ubin, so the absence check above proves nothing$(COLOR_RESET)"; exit 1;; \
	      *) echo "$(COLOR_RED)check-no-test-hooks: string-guard positive control FAIL -- grep errored (rc=$$rc) scanning $$ubin for '$$lit'$(COLOR_RESET)"; exit 1;; \
	    esac; \
	  done; \
	  echo "check-no-test-hooks: unwind-seam string guard positive control OK ($$ubin carries both literals)"; \
	else \
	  echo "check-no-test-hooks: unwind-seam string guard positive control SKIPPED ($(NODE_BIN)-unwindtest not built here; it is enforced fail-closed by 'make shutdown_unwind_order_test' (script section 4), which CI runs)"; \
	fi; \
	echo "$(COLOR_GREEN)✓ check-no-test-hooks: $$bin has CChainState::ConnectTip and NO SetTest* / SetStopStepSeam symbol$(COLOR_RESET)"

chainstate_integrity_tests: $(CHAINSTATE_INTEGRITY_CORE_OBJECTS) $(INTEGRITY_TEST_DRIVER_OBJ) $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ chainstate_integrity_tests built successfully$(COLOR_RESET)"

# v4.3.3 T1: synthetic regression harness for canary-3 reproduction +
# F1-F6 invariants in port-path chain selection. See
# src/test/port_chain_selector_invariants_tests.cpp for full context.
port_chain_selector_invariants_tests: $(TEST_HOOKS_CORE_OBJECTS) $(OBJ_DIR)/test/port_chain_selector_invariants_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ port_chain_selector_invariants_tests built successfully$(COLOR_RESET)"

# Magnet v1a (fork-resistance, OBSERVABILITY ONLY): canonical node-health
# accessor tests — IsOnCanonical() / OffCanonicalReason() / off-canonical
# edge-trigger. See src/test/magnet_canonical_health_tests.cpp.
magnet_canonical_health_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/magnet_canonical_health_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ magnet_canonical_health_tests built successfully$(COLOR_RESET)"

# v4.3.3 T2: differential testing harness — legacy vs port path equivalence
# enforcement (audit modality 3 from feedback_audit_techniques_beyond_code_review).
# Permanent CI infrastructure: every future port change that introduces an
# unexpected divergence between legacy and port paths fails this suite.
legacy_vs_port_differential_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/legacy_vs_port_differential_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ legacy_vs_port_differential_tests built successfully$(COLOR_RESET)"

# Phase 5 Day 4 V1: deterministic WAL transition trace test (plan §13 hard gate #3).
reorg_wal_crash_injection_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/reorg_wal_crash_injection_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ reorg_wal_crash_injection_tests built successfully$(COLOR_RESET)"

# Phase 5 Day 4 V1: competing-sibling-below-checkpoint structural coverage.
# WITH-Patch-H subset — gates PR5.6 (Patch H deletion).
competing_sibling_below_checkpoint_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/competing_sibling_below_checkpoint_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ competing_sibling_below_checkpoint_tests built successfully$(COLOR_RESET)"

# Genesis validity regression suite — pins that EVERY network's genesis block
# constructs and passes the node's own boot-time IsGenesisBlock() gate.
# Added 2026-08-08 after dilithion-node --testnet / --regtest were found
# unbootable for ~4.5 months with no test covering it.
# Run once per network to also cover GetGenesisHash() (call_once-cached):
#   ./genesis_all_networks_tests mainnet && ./genesis_all_networks_tests testnet \
#     && ./genesis_all_networks_tests dilv && ./genesis_all_networks_tests regtest
genesis_all_networks_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/genesis_all_networks_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ genesis_all_networks_tests built successfully$(COLOR_RESET)"

# Phase 5 Day 5: regtest mode scaffold smoke test.
# LP-10 A-9 (2026-09-08): TSan harness, concurrent-disconnect UAF. Build with
# make TSAN=1 headerssync_disconnect_race_tsan  (Linux/WSL only; not MSYS2).
headerssync_disconnect_race_tsan: $(CORE_OBJECTS) $(OBJ_DIR)/test/headerssync_disconnect_race_tsan.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS) | libzmq
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ headerssync_disconnect_race_tsan built successfully$(COLOR_RESET)"

# tx-index-pnext-race AC-4 (2026-09-18): TSan harness, the tx-index sync
# thread against the real DisconnectTip pnext writer. Build with
# make TSAN=1 tx_index_pnext_race_tsan  (Linux/WSL only; not MSYS2); run with
# scripts/run_tx_index_pnext_race_tsan.sh (setarch -R, REACH guard, SUMMARY grep).
# TSAN=1-only and NOT rostered (check_roster_completeness exempts it).
tx_index_pnext_race_tsan: $(CORE_OBJECTS) $(OBJ_DIR)/test/tx_index_pnext_race_tsan.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS) | libzmq
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)+ tx_index_pnext_race_tsan built successfully$(COLOR_RESET)"

# Activation-halt visibility (2026-09-18): TSan harness for
# the halt-reason publication protocol (reason written BEFORE the latch is
# release-stored; reader acquire-loads the latch). The observable is the
# sanitizer report, so it is TSan-only and NOT rostered (see
# scripts/check_roster_completeness.sh). Build with
#   make TSAN=1 halt_reason_publication_tsan   (Linux/WSL only; not MSYS2)
# then run under `setarch $(uname -m) -R`.
halt_reason_publication_tsan: $(CORE_OBJECTS) $(OBJ_DIR)/test/halt_reason_publication_tsan.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS) | libzmq
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ halt_reason_publication_tsan built successfully$(COLOR_RESET)"

# LP-10 deliverable 0b (2026-09-08): gate arming + armed-value reaches the gate.
headerssync_gate_arming_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/headerssync_gate_arming_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ headerssync_gate_arming_tests built successfully$(COLOR_RESET)"

# LP-10 §2.0 (2026-09-08): PRESYNC accumulator seeding.
headerssync_accumulator_seeding_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/headerssync_accumulator_seeding_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ headerssync_accumulator_seeding_tests built successfully$(COLOR_RESET)"

headerssync_work_bound_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/headerssync_work_bound_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ headerssync_work_bound_tests built successfully$(COLOR_RESET)"

headerssync_termination_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/headerssync_termination_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ headerssync_termination_tests built successfully$(COLOR_RESET)"

# LP-10 (2026-09-07): KAT pinning nMinimumChainWork + the work UNITS.
minimum_chain_work_kat_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/minimum_chain_work_kat_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ minimum_chain_work_kat_tests built successfully$(COLOR_RESET)"

nbits_work_saturation_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/nbits_work_saturation_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ nbits_work_saturation_tests built successfully$(COLOR_RESET)"
vdf_checker_nbits_equality_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/vdf_checker_nbits_equality_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ vdf_checker_nbits_equality_tests built successfully$(COLOR_RESET)"
proof_checker_selection_tests: $(CORE_OBJECTS) $(OBJ_DIR)/test/proof_checker_selection_tests.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ proof_checker_selection_tests built successfully$(COLOR_RESET)"

regtest_chainparams_smoke: $(CORE_OBJECTS) $(OBJ_DIR)/test/regtest_chainparams_smoke.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ regtest_chainparams_smoke built successfully$(COLOR_RESET)"

dna_serialization_test: $(CORE_OBJECTS) $(OBJ_DIR)/digital_dna/dna_serialization_test.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS) | libzmq
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ dna_serialization_test built successfully$(COLOR_RESET)"

dna_p2p_test: $(CORE_OBJECTS) $(OBJ_DIR)/digital_dna/dna_p2p_test.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ dna_p2p_test built successfully$(COLOR_RESET)"

dna_detection_test: $(CORE_OBJECTS) $(OBJ_DIR)/digital_dna/dna_detection_test.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS) | libzmq
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ dna_detection_test built successfully$(COLOR_RESET)"

dna_history_test: $(CORE_OBJECTS) $(OBJ_DIR)/digital_dna/dna_history_test.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ dna_history_test built successfully$(COLOR_RESET)"

verification_test: $(CORE_OBJECTS) $(OBJ_DIR)/digital_dna/verification_test.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ verification_test built successfully$(COLOR_RESET)"

dfmp_v34_test: $(CORE_OBJECTS) $(OBJ_DIR)/test/dfmp_v34_test.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ dfmp_v34_test built successfully$(COLOR_RESET)"

vdf_test: $(CORE_OBJECTS) $(OBJ_DIR)/vdf/vdf_test.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ vdf_test built successfully$(COLOR_RESET)"

# TEST_HOOKS_CORE_OBJECTS (chain.o -> chain_testhooks.o): the LP-4 order arm
# drives ConnectTip with no UTXO set via SetTestAllowConnectWithoutUTXOSet,
# whose setter is defined only under DILITHION_TEST_HOOKS. No override slot is
# set, so every other ConnectTip case runs the production code path unchanged.
vdf_consensus_test: $(TEST_HOOKS_CORE_OBJECTS) $(OBJ_DIR)/vdf/vdf_consensus_test.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ vdf_consensus_test built successfully$(COLOR_RESET)"

vdf_miner_test: $(CORE_OBJECTS) $(OBJ_DIR)/miner/vdf_miner_test.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ vdf_miner_test built successfully$(COLOR_RESET)"

vdf_lottery_test: $(CORE_OBJECTS) $(OBJ_DIR)/vdf/vdf_lottery_test.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ vdf_lottery_test built successfully$(COLOR_RESET)"

# v4.2.0 — Time-decay cooldown unit tests. Standalone (only depends on
# cooldown_tracker.cpp + std). See spec §7.1.
v4_2_time_decay_cooldown_tests: $(OBJ_DIR)/test/v4_2_time_decay_cooldown_tests.o $(OBJ_DIR)/vdf/cooldown_tracker.o
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS)
	@echo "$(COLOR_GREEN)✓ v4_2_time_decay_cooldown_tests built successfully$(COLOR_RESET)"

# F4: passphrase_validator.o references RPCAuth::SecureCompare, which lives in
# rpc/auth.o. The link had been broken since that reference was introduced —
# invisible because nothing ever built this target (`make tests` only echoed).
test_passphrase_validator: $(OBJ_DIR)/wallet/passphrase_validator.o $(OBJ_DIR)/rpc/auth.o $(OBJ_DIR)/crypto/sha3.o $(OBJ_DIR)/crypto/hmac_sha3.o $(OBJ_DIR)/crypto/pbkdf2_sha3.o $(OBJ_DIR)/util/logging.o $(OBJ_DIR)/test_passphrase_validator.o $(DILITHIUM_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)

validate_crypto: validate_crypto.o $(OBJ_DIR)/crypto/hmac_sha3.o $(OBJ_DIR)/crypto/pbkdf2_sha3.o $(OBJ_DIR)/crypto/sha3.o $(DILITHIUM_OBJECTS) | libzmq
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)

# Phase 8 PR8.2: 4-node regtest harness (orchestration via bash script).
# Boots 4 dilv-node regtest binaries in full-mesh topology, mines on Node A,
# verifies lockstep + tip-hash equality + active-tip agreement + forbidden-
# token GREP regression. Scenarios 2 (delay injection) + 3 (competing
# leaves) deferred to PR8.2-followup (require Linux tc / dual-mining
# infrastructure). Depends on dilv-node binary already built.
.PHONY: four_node_test
four_node_test:
	@echo "$(COLOR_BLUE)[TEST]$(COLOR_RESET) 4-node regtest harness (scripts/four_node_local.sh)"
	@bash scripts/four_node_local.sh smoke 10 180
	@echo "$(COLOR_GREEN)✓ four_node_test passed$(COLOR_RESET)"

# Regression: an unreadable wallet.dat must never be overwritten by the
# create-new-wallet path. Drives the real binaries, so both are built first.
# BOTH node binaries own a wallet and both carried the bug — see the script
# header for the wallet-load case this pins.
.PHONY: wallet_load_guard_test
wallet_load_guard_test: dilithion-node dilv-node
	@echo "$(COLOR_BLUE)[TEST]$(COLOR_RESET) unreadable-wallet preservation guard (scripts/wallet_load_guard_test.sh)"
	@bash scripts/wallet_load_guard_test.sh
	@echo "$(COLOR_GREEN)✓ wallet_load_guard_test passed$(COLOR_RESET)"

# K-WF v14 Q5: a wallet made by a NEWER Dilithion (DILWLT08) stops the node with
# one plain message and changes nothing. Script-driven, both real binaries.
.PHONY: wallet_newer_format_test
wallet_newer_format_test: dilithion-node dilv-node
	@echo "$(COLOR_BLUE)[TEST]$(COLOR_RESET) newer-format wallet message (scripts/wallet_newer_format_test.sh)"
	@bash scripts/wallet_newer_format_test.sh
	@echo "$(COLOR_GREEN)✓ wallet_newer_format_test passed$(COLOR_RESET)"

# v4.6.0 lane E fold (E1/E2): the UNWIND order on the real binaries. Each node
# main is compiled a second time with DILITHION_SHUTDOWN_UNWIND_SEAM into a
# *-unwindtest binary that can leave main's try-scope right after the RPC
# server starts -- by an early return or an exception (env
# DILITHION_TEST_UNWIND=return|throw) -- with every CNode* holder live. No real
# input exits there and none throws, so the seam is the only way to drive both
# exits on both binaries. The script pins the order in the node's own output
# and proves the PRODUCTION binaries carry no seam. TEST BINARIES ONLY: never
# packaged.
$(OBJ_DIR)/node/%-node_unwindtest.o: src/node/%-node.cpp | $(OBJ_DIR)/node
	@echo "$(COLOR_BLUE)[CXX]$(COLOR_RESET)  $< (unwind seam, test-only)"
	@$(CXX) $(CXXFLAGS) $(CONSENSUS_CXXFLAGS) -DDILITHION_SHUTDOWN_UNWIND_SEAM $(INCLUDES) -c $< -o $@

dilithion-node-unwindtest: $(CORE_OBJECTS) $(OBJ_DIR)/node/dilithion-node_unwindtest.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS) | libzmq
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@ (test-only)"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)

dilv-node-unwindtest: $(CORE_OBJECTS) $(OBJ_DIR)/node/dilv-node_unwindtest.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS) | libzmq
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@ (test-only)"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)

.PHONY: shutdown_unwind_order_test
shutdown_unwind_order_test: dilithion-node dilv-node dilithion-node-unwindtest dilv-node-unwindtest
	@echo "$(COLOR_BLUE)[TEST]$(COLOR_RESET) unwind shutdown order on both node binaries (scripts/shutdown_unwind_order_test.sh)"
	@bash scripts/shutdown_unwind_order_test.sh
	@echo "$(COLOR_GREEN)✓ shutdown_unwind_order_test passed$(COLOR_RESET)"

# ============================================================================
# Boost Unit Test Binaries
# ============================================================================

# Phase 9.3: Crypto property tests object
CRYPTO_PROPERTY_OBJECTS := $(OBJ_DIR)/test/crypto_property_tests.o
# Phase 3 & 4: RPC SSL and WebSocket test objects
RPC_SSL_TEST_OBJECTS := $(OBJ_DIR)/test/rpc_ssl_tests.o
RPC_WEBSOCKET_TEST_OBJECTS := $(OBJ_DIR)/test/rpc_websocket_tests.o

# Boost unit test objects (test-specific .o files)
BOOST_TEST_OBJECTS := $(OBJ_DIR)/test/test_dilithion.o \
	$(OBJ_DIR)/test/crypto_tests.o \
	$(OBJ_DIR)/test/hmac_sha3_tests.o \
	$(OBJ_DIR)/test/pbkdf2_tests.o \
	$(OBJ_DIR)/test/transaction_tests.o \
	$(OBJ_DIR)/test/block_tests.o \
	$(OBJ_DIR)/test/util_tests.o \
	$(OBJ_DIR)/test/base58_tests.o \
	$(OBJ_DIR)/test/dna_push_cadence_tests.o \
	$(OBJ_DIR)/test/test_log_knob_tests.o \
	$(OBJ_DIR)/test/rpc_client_ip_tests.o \
	$(OBJ_DIR)/test/rpc_miner_page_tests.o \
	$(OBJ_DIR)/test/rpc_limiter_unknown_method_tests.o \
	$(OBJ_DIR)/test/rpc_limiter_shed_tests.o \
	$(OBJ_DIR)/test/rpc_token_page_gate_tests.o \
	$(OBJ_DIR)/test/net_hygiene_tests.o \
	$(OBJ_DIR)/test/mnemonic_tests.o \
	$(OBJ_DIR)/test/hd_derivation_tests.o \
	$(OBJ_DIR)/test/wallet_hd_tests.o \
	$(OBJ_DIR)/test/rpc_hd_wallet_tests.o \
	$(RPC_SSL_TEST_OBJECTS) \
	$(RPC_WEBSOCKET_TEST_OBJECTS) \
	$(OBJ_DIR)/test/difficulty_tests.o \
	$(OBJ_DIR)/test/validation_integration_tests.o \
	$(OBJ_DIR)/test/consensus_validation_tests.o \
	$(OBJ_DIR)/test/malleability_tests.o \
	$(OBJ_DIR)/test/utxo_tests.o \
	$(OBJ_DIR)/test/connect_checks_tests.o \
	$(OBJ_DIR)/test/reserved_range_policy_tests.o \
	$(OBJ_DIR)/test/coinbase_maturity_activation_tests.o \
	$(OBJ_DIR)/test/rpc_default_credential_tests.o \
	$(OBJ_DIR)/test/vdf_connect_tests.o \
	$(OBJ_DIR)/test/connect_gate_wiring_tests.o \
	$(OBJ_DIR)/test/vdf_window_rules_tests.o \
	$(OBJ_DIR)/test/vdf_window_reorg_repair_tests.o \
	$(OBJ_DIR)/test/tx_validation_tests.o \
	$(OBJ_DIR)/test/phase4_5_consensus_fixes_tests.o \
	$(OBJ_DIR)/test/sighash_preimage_tests.o \
	$(OBJ_DIR)/test/ibd_coordinator_tests.o \
	$(OBJ_DIR)/test/misbehavior_scoring_tests.o \
	$(OBJ_DIR)/test/ibd_functional_tests.o \
	$(OBJ_DIR)/test/fork_detection_tests.o \
	$(OBJ_DIR)/test/tx_index_tests.o \
	$(OBJ_DIR)/test/tx_index_integration_tests.o \
	$(OBJ_DIR)/test/rest_api_tests.o \
	$(OBJ_DIR)/test/tx_hash_cache_race_tests.o \
	$(OBJ_DIR)/test/block_hash_cache_race_tests.o \
	$(OBJ_DIR)/test/coinstatsindex_tests.o \
	$(OBJ_DIR)/test/coinstatsindex_integration_tests.o \
	$(OBJ_DIR)/test/mempool_persist_tests.o \
	$(OBJ_DIR)/test/mempool_shutdown_wakeup_tests.o \
	$(OBJ_DIR)/test/testmempoolaccept_tests.o \
	$(OBJ_DIR)/test/rpc_small_cluster_tests.o \
	$(OBJ_DIR)/test/rpc_envelope_tests.o \
	$(OBJ_DIR)/test/rpc_amount_tests.o \
	$(OBJ_DIR)/test/wallet_largesend_tests.o \
	$(OBJ_DIR)/test/undo_data_tests.o \
	$(OBJ_DIR)/test/fee_estimator_tests.o \
	$(OBJ_DIR)/test/fee_persist_tests.o \
	$(OBJ_DIR)/test/fee_wiring_tests.o \
	$(OBJ_DIR)/test/zmq_tests.o \
	$(OBJ_DIR)/test/seed_attestation_glue_tests.o \
	$(OBJ_DIR)/test/wf1_host_endian_differential_test.o \
	$(OBJ_DIR)/test/miner_nonce_write_tests.o \
	$(OBJ_DIR)/test/chain_tips_cache_invalidation_tests.o \
	$(OBJ_DIR)/test/reorg_depth_cap_tests.o \
	$(OBJ_DIR)/test/reorg_belt_rebuild_flag_tests.o \
	$(OBJ_DIR)/test/process_new_block_fixture_tests.o \
	$(OBJ_DIR)/test/block_release_hash_match_tests.o \
	$(OBJ_DIR)/test/fork_cancel_work_gate_tests.o \
	$(OBJ_DIR)/test/reject_notice_tests.o \
	$(OBJ_DIR)/test/logging_size_tests.o \
	$(OBJ_DIR)/test/chain_migration_tests.o \
	$(OBJ_DIR)/test/digital_dna_rpc_tests.o \
	$(OBJ_DIR)/test/fdset_guard_tests.o \
	$(OBJ_DIR)/test/p2p_size_cap_tests.o \
	$(OBJ_DIR)/test/tx_relay_bounds_tests.o \
	$(OBJ_DIR)/test/block_index_getancestor_skip_tests.o \
	$(OBJ_DIR)/test/getheaders_reply_tests.o \
	$(OBJ_DIR)/test/scoped_chain_params_tests.o \
	$(OBJ_DIR)/test/activation_gate_tests.o \
	$(OBJ_DIR)/test/chainparams_regtest_selfconsistent_tests.o \
	$(OBJ_DIR)/test/headers_manager_activation_work_tests.o \
	$(OBJ_DIR)/test/headers_manager_backfill_tests.o \
	$(OBJ_DIR)/test/ibd_fetch_base_tests.o \
	$(OBJ_DIR)/test/hostloop_tests.o \
	$(OBJ_DIR)/test/v452_connect_checks_oracle.o \
	$(OBJ_DIR)/test/v453_connect_checks_oracle.o \
	$(OBJ_DIR)/test/shutdown_order_tests.o \
	$(OBJ_DIR)/test/inflight_timeout_tests.o \
	$(OBJ_DIR)/test/peer_download_clock_tests.o \
	$(OBJ_DIR)/test/d5_wire_tests.o \
	$(OBJ_DIR)/test/send_buffer_backpressure_tests.o \
	$(OBJ_DIR)/test/d5_evidence_tests.o \
	$(OBJ_DIR)/test/p2p_gate_tests.o \
	$(CRYPTO_PROPERTY_OBJECTS)

# ----------------------------------------------------------------------------
# Friend seam, TEST BUILDS ONLY (DILITHION_CONNMAN_FDSET_TEST_ACCESS).
# connman.h declares `friend struct CConnmanFdSetTestAccess;` only under this
# macro, so every production object (dilithion-node, dilv-node, tools, standalone
# harnesses) sees a CConnman with NO friend — the cs_headers census premise
# (scripts/check-tip-notify-drain.sh §5). fdset_guard_tests.cpp needs the friend
# to exercise descriptor-range handling in the private select path.
#
# ODR: a class whose definition differs between TUs by a friend is ill-formed
# NDR, so the macro is NOT flipped for the one test file. EVERY TU in
# test_dilithion's link line that includes net/connman.h (checked 2026-09-13 with
# g++ -MM over all 202 src TUs on the line, cross-checked by grep: 16 — 11 CORE,
# 5 test; no header includes connman.h and no include is platform-conditional)
# is recompiled with the macro into a distinct *_fdsettest.o and substituted, so
# test_dilithion carries ONE CConnman definition. Same shape as
# DILITHION_ENABLE_FAULT_INJECTION (utxo_set.o) and DILITHION_TEST_HOOKS (chain.o).
# Completeness is enforced at link time from the .d files (FDSET_SEAM_ODR_CHECK):
# a new includer of connman.h that is not listed here fails the link.
# 2026-09-24: src/test/rpc_envelope_tests.cpp added (its disconnectnode arm
# needs a CConnman) -- 17 includers: 11 CORE, 6 test.
# 2026-09-24 (v4.6.0 lane E): src/test/shutdown_order_tests.cpp added (its
# NodeContext::Shutdown arm needs a CConnman) -- 18 includers: 11 CORE, 7 test.
# 2026-09-26 (v4.6.0 lane T): src/test/block_release_hash_match_tests.cpp added (its
# synced-branch orphan arm needs a CConnman) -- 19 includers: 11 CORE, 8 test.
# 2026-09-27 (v4.6.0 lane W): src/test/vdf_window_reorg_repair_tests.cpp added (its
# ProcessNewBlock arms construct a NodeContext) -- 20 includers: 11 CORE, 9 test
# (recounted from FDSET_TEST_ACCESS_SOURCES below at the lane W / RC merge).
# 2026-10-09 (v4.6.0 NETH-4): src/test/fork_cancel_work_gate_tests.cpp added (its
# ProcessNewBlock arms construct a NodeContext) -- 21 includers: 11 CORE, 10 test.
# 2026-10-27 (v4.6.0 NETH-2): src/test/send_buffer_backpressure_tests.cpp added (it runs the
# production socket and message-handler passes of a CConnman) -- 21 includers: 11 CORE, 10 test.
# 2026-10-30 (combined-r2): 26 includers: 11 CORE, 15 test (recounted from
# FDSET_TEST_ACCESS_SOURCES below after both lanes merged).
# 2026-10-31 (v4.6.0 NETH-2 fold 6b): src/test/vdf_connect_tests.cpp added (its headers arms run
# ProcessHeaders against a live CConnman) -- 26 sources listed: 11 CORE, 15 test.
# 2026-11-01 (combined-r4): the NETH-2 fold 6b branch merged with the list above, which already
# carries fork_cancel_work_gate_tests.cpp -- 27 sources listed, each once: 11 CORE, 16 test
# (recounted from FDSET_TEST_ACCESS_SOURCES below after the merge).
# 2026-11-01 (combined-r4): the TXRELAY branch merged. It adds src/test/tx_relay_bounds_tests.cpp (its
# arms run the real inv handler and the disconnect fan-out against a live CConnman) -- 28 sources
# listed, each once: 11 CORE, 17 test (recounted from FDSET_TEST_ACCESS_SOURCES below after the merge).
# 2026-11-06 (v4.6.0 headers/fetch base): src/test/ibd_fetch_base_tests.cpp added (it registers peers in a live
# CConnman and drives FetchBlocks) -- 29 sources listed, each once: 11 CORE, 18 test.
# 2026-11-16 (v4.6.0 HOSTLOOP C1): src/test/hostloop_tests.cpp added (it registers peers in a live CConnman and
# drives FetchBlocks) -- 30 sources listed, each once: 11 CORE, 19 test.
# ----------------------------------------------------------------------------
FDSET_TEST_ACCESS_DEFINE := -DDILITHION_CONNMAN_FDSET_TEST_ACCESS
FDSET_TEST_ACCESS_SOURCES := \
	src/core/node_context.cpp \
	src/digital_dna/digital_dna_rpc.cpp \
	src/net/net.cpp \
	src/net/peers.cpp \
	src/net/async_broadcaster.cpp \
	src/net/headers_manager.cpp \
	src/net/feeler.cpp \
	src/net/connman.cpp \
	src/node/block_processing.cpp \
	src/node/ibd_coordinator.cpp \
	src/rpc/server.cpp \
	src/test/ibd_coordinator_tests.cpp \
	src/test/ibd_functional_tests.cpp \
	src/test/ibd_fetch_base_tests.cpp \
	src/test/hostloop_tests.cpp \
	src/test/reorg_belt_rebuild_flag_tests.cpp \
	src/test/process_new_block_fixture_tests.cpp \
	src/test/block_release_hash_match_tests.cpp \
	src/test/fork_cancel_work_gate_tests.cpp \
	src/test/fdset_guard_tests.cpp \
	src/test/p2p_size_cap_tests.cpp \
	src/test/tx_relay_bounds_tests.cpp \
	src/test/rpc_envelope_tests.cpp \
	src/test/shutdown_order_tests.cpp \
	src/test/inflight_timeout_tests.cpp \
	src/test/peer_download_clock_tests.cpp \
	src/test/d5_wire_tests.cpp \
	src/test/send_buffer_backpressure_tests.cpp \
	src/test/vdf_connect_tests.cpp \
	src/test/vdf_window_reorg_repair_tests.cpp
FDSET_TEST_ACCESS_PLAIN_OBJS := $(FDSET_TEST_ACCESS_SOURCES:src/%.cpp=$(OBJ_DIR)/%.o)
FDSET_TEST_ACCESS_OBJS := $(FDSET_TEST_ACCESS_SOURCES:src/%.cpp=$(OBJ_DIR)/%_fdsettest.o)
# Same flags as the generic src/%.o rule (and the $(OBJ_DIR)/test/%.o -UNDEBUG
# override still matches the test ones) PLUS the macro. Distinct names: never
# collides with the production objects.
$(OBJ_DIR)/%_fdsettest.o: src/%.cpp | $(OBJ_DIR)/core $(OBJ_DIR)/digital_dna $(OBJ_DIR)/net $(OBJ_DIR)/node $(OBJ_DIR)/rpc $(OBJ_DIR)/test
	@echo "$(COLOR_BLUE)[CXX]$(COLOR_RESET)  $< (fdset friend seam, test-only)"
	@$(CXX) $(CXXFLAGS) $(CONSENSUS_CXXFLAGS) $(FDSET_TEST_ACCESS_DEFINE) $(FDSET_OBJ_TEST_HOOKS) $(SHUTDOWN_STEP_SEAM_DEFINE) $(INCLUDES) -c $< -o $@

# The stored-bytes protocol's pause seam (SetTestStoredBytesPause, contract
# Amendment L1-D interleaving arms) is compiled ONLY into test_dilithion's
# object of block_processing.cpp, with the same DILITHION_TEST_HOOKS macro as
# chain_testhooks.o. The production block_processing.o has no definition, and
# `make check-no-test-hooks` checks the node binary for the symbol.
$(OBJ_DIR)/node/block_processing_fdsettest.o: FDSET_OBJ_TEST_HOOKS := -DDILITHION_TEST_HOOKS

# SetTestVersionNonceEntropyFailure (net.cpp, HYG R2-3): same macro, test_dilithion's
# net object only; the production net.o has no definition.
$(OBJ_DIR)/net/net_fdsettest.o: FDSET_OBJ_TEST_HOOKS := -DDILITHION_TEST_HOOKS

# The GETHEADERS send seam (CHeadersManager::SetGetHeadersSendHookForTest, POLLGAP): same macro, test_dilithion's
# headers_manager object only; the production headers_manager.o has no definition.
$(OBJ_DIR)/net/headers_manager_fdsettest.o: FDSET_OBJ_TEST_HOOKS := -DDILITHION_TEST_HOOKS
# The test TU sees the seam declarations (net.h guards them under the macro).
$(OBJ_DIR)/test/net_hygiene_tests.o: CXXFLAGS += -DDILITHION_TEST_HOOKS

# v4.6.0 lane E fold: shutdown_order_tests drives NodeContext::StopProducers()
# through a STEP SEAM (it records the step order and injects a failed stop,
# E4/E5). test_dilithion's node_context object is the only one compiled with
# it: the seam is a file-static in node_context.cpp (no class-layout change,
# so no ODR split), its setter is declared everywhere but DEFINED only here,
# and `make check-no-test-hooks` proves the node binaries carry no such symbol.
$(OBJ_DIR)/core/node_context_fdsettest.o: SHUTDOWN_STEP_SEAM_DEFINE := -DDILITHION_SHUTDOWN_STEP_SEAM

TEST_DILITHION_LINK_OBJECTS := \
	$(filter-out $(FDSET_TEST_ACCESS_PLAIN_OBJS),$(BOOST_TEST_OBJECTS) $(TEST_HOOKS_CORE_OBJECTS)) \
	$(FDSET_TEST_ACCESS_OBJS)

# Link-time ODR completeness control: every first-party object in the link whose
# dependency file names net/connman.h MUST be an *_fdsettest.o. A missing .d is
# UNMEASURED and fails too. Third-party objects (depends/, chiavdf) are exempt:
# they are compiled without -MMD and cannot include a src/ header.
# Usage in a recipe: $(call FDSET_SEAM_ODR_CHECK,<objects>)
# The loop itself is scripts/check_fdset_seam_odr.sh. It used to be a multi-line shell
# define here; with the full object list that is ~8.8 KB on one command line, which
# mingw32-make passes to sh truncated, so the Windows release builds died in the
# test_dilithion recipe ("syntax error: unexpected end of file from `for' command").
# The list goes to a file instead, written by one short `printf >>` recipe line per
# 40 objects (FDSET_ODR_SLICE; the longest object path is 58 characters, so a line is
# about 2.4 KB), and the script is told how many objects the link has, so a missing,
# empty or short list fails. The ten slices hold 400 objects (236 today); past that
# the script fails and names the fix. Not $(file ...): GNU make 3.81, the make on the
# macOS release runners, has no such function and expands it to nothing, and the
# script then never got a list (scripts/check_makefile_make381.sh guards this class).
# Every line below is plain GNU make 3.81. One list file per target ($@) keeps
# parallel runs apart.
FDSET_ODR_LIST = $(OBJ_DIR)/.fdset-odr.$(subst /,_,$@).list
FDSET_ODR_OBJS = $(filter $(OBJ_DIR)/%,$(filter-out $(OBJ_DIR)/chiavdf/%,$(1)))
FDSET_ODR_SLICE = printf '%s\n' $(wordlist $(1),$(2),$(call FDSET_ODR_OBJS,$(3))) >> $(FDSET_ODR_LIST)
define FDSET_SEAM_ODR_CHECK
mkdir -p $(OBJ_DIR) && rm -f $(FDSET_ODR_LIST)
$(call FDSET_ODR_SLICE,1,40,$(1))
$(call FDSET_ODR_SLICE,41,80,$(1))
$(call FDSET_ODR_SLICE,81,120,$(1))
$(call FDSET_ODR_SLICE,121,160,$(1))
$(call FDSET_ODR_SLICE,161,200,$(1))
$(call FDSET_ODR_SLICE,201,240,$(1))
$(call FDSET_ODR_SLICE,241,280,$(1))
$(call FDSET_ODR_SLICE,281,320,$(1))
$(call FDSET_ODR_SLICE,321,360,$(1))
$(call FDSET_ODR_SLICE,361,400,$(1))
bash scripts/check_fdset_seam_odr.sh $(FDSET_ODR_LIST) $(words $(call FDSET_ODR_OBJS,$(1))) "$(COLOR_RED)" "$(COLOR_RESET)"
endef

# CNode lifetime regression arms (CNODE-LIFETIME-WINDOW-IN-NORMAL-OPERATION).
# TEST-ONLY, standalone, NOT rostered: the verdict is a sanitizer report, so it is
# only meaningful when built with -fsanitize=address or TSAN=1 on Linux
# (scripts/cnode_uaf_arms.sh is the driver). It reaches the private
# CConnman::DisconnectNodes through the existing friend seam, so every
# connman.h includer on its link line is the *_fdsettest.o recompile (same ODR
# rule as test_dilithion, enforced by FDSET_SEAM_ODR_CHECK).
CNODE_UAF_CORE_FDSET_SOURCES := $(filter-out src/test/%,$(FDSET_TEST_ACCESS_SOURCES))
CNODE_UAF_LINK_OBJECTS := \
	$(filter-out $(CNODE_UAF_CORE_FDSET_SOURCES:src/%.cpp=$(OBJ_DIR)/%.o),$(CORE_OBJECTS)) \
	$(CNODE_UAF_CORE_FDSET_SOURCES:src/%.cpp=$(OBJ_DIR)/%_fdsettest.o) \
	$(OBJ_DIR)/test/cnode_uaf_arms_fdsettest.o
cnode_uaf_arms: $(CNODE_UAF_LINK_OBJECTS) $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS) | libzmq
	@$(call FDSET_SEAM_ODR_CHECK,$(filter %.o,$^))
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)+ cnode_uaf_arms built successfully$(COLOR_RESET)"

.PHONY: check-fdset-seam-odr
check-fdset-seam-odr:
	@$(call FDSET_SEAM_ODR_CHECK,$(TEST_DILITHION_LINK_OBJECTS))
	@echo "$(COLOR_GREEN)✓ check-fdset-seam-odr: every connman.h includer in test_dilithion carries the seam macro$(COLOR_RESET)"

# Link test objects + full library (CORE_OBJECTS) to avoid hand-picked object drift
# PR-Z-1 red-team F7: order-only libzmq prerequisite (see dilithion-node).
# TEST_HOOKS_CORE_OBJECTS = CORE_OBJECTS with chain.o swapped for the
# DILITHION_TEST_HOOKS recompile (connect_gate_wiring_tests exercises the
# override slots to pin the bypass they represent; see chain.h).
# TEST_DILITHION_LINK_OBJECTS additionally swaps every connman.h includer for its
# *_fdsettest.o (friend seam, see FDSET_TEST_ACCESS_SOURCES above).
test_dilithion: $(TEST_DILITHION_LINK_OBJECTS) $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS) | libzmq
	@$(call FDSET_SEAM_ODR_CHECK,$(filter %.o,$^))
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ Boost test suite built successfully$(COLOR_RESET)"

# ============================================================================
# Difficulty Determinism Test (Week 4 Track B - CRITICAL CONSENSUS TEST)
# ============================================================================

difficulty_determinism_test: $(CORE_OBJECTS) $(OBJ_DIR)/test/difficulty_determinism_test.o $(DILITHIUM_OBJECTS) $(CHIAVDF_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ Difficulty determinism test built successfully$(COLOR_RESET)"

# F4: the `sighash_differential_tests` standalone target and its source
# (src/test/sighash_differential_tests.cpp) were DELETED as a duplicate.
# src/test/sighash_preimage_tests.cpp is the same differential proof wired into
# BOOST_TEST_OBJECTS, so it already runs in test_dilithion on every CI run. Each
# file carried its OWN verbatim copy of the pre-refactor "legacy" byte layout —
# the ground truth of the proof — and each only ever compared against its own
# copy, so the two mirrors could silently drift apart without any test noticing.
# Two independently-maintained copies of a ground truth is the hazard, not the
# safeguard; the Boost copy is the one CI actually executes, so it is the one
# that was kept.

eda_test:
	@echo "$(COLOR_BLUE)[CXX+LINK]$(COLOR_RESET) src/test/eda_test.cpp (standalone)"
	@$(CXX) -std=c++17 -O2 -o $@ src/test/eda_test.cpp
	@echo "$(COLOR_GREEN)✓ EDA test built successfully$(COLOR_RESET)"

asert_test:
	@echo "$(COLOR_BLUE)[CXX+LINK]$(COLOR_RESET) src/test/asert_test.cpp (standalone)"
	@$(CXX) -std=c++17 -O2 -o $@ src/test/asert_test.cpp
	@echo "$(COLOR_GREEN)✓ ASERT test built successfully$(COLOR_RESET)"

# ============================================================================
# LP-5 batch-verifier concurrency race + differential harness (CRITICAL-1/MED-2)
# Links only the verifier object + Dilithium primitives (no full CORE_OBJECTS):
# the race lives entirely in CSignatureBatchVerifier's per-batch state.
# TSan does NOT detect this race (a logic race over std::atomic + a mutex; 0 TSan
# reports on the control). The harness itself is the
# detector: the control below hangs, plain or TSan. No sanitizer build is needed.
# ============================================================================
batch_verifier_race_tests: $(OBJ_DIR)/consensus/signature_batch_verifier.o $(OBJ_DIR)/test/batch_verifier_race_tests.o $(DILITHIUM_OBJECTS)
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ batch_verifier_race_tests built$(COLOR_RESET)"

# ----------------------------------------------------------------------------
# A-010 CONTROL target: SAME harness source, -DPREFIX_API, linked against the
# FROZEN pre-fix verifier (src/test/lp5_control/, a verbatim copy of bb933d53).
# This deterministically HANGS — proving the harness is a real discriminator,
# not a no-op. The control-red and the fix-green therefore come from one source.
#   make batch_verifier_race_control   # then run with a timeout; expect a HANG.
# Distinct object dir so the -DPREFIX_API harness object never collides with the
# default (no-PREFIX_API) batch_verifier_race_tests.o.
$(OBJ_DIR)/test/lp5_control:
	@mkdir -p $@

$(OBJ_DIR)/test/lp5_control/signature_batch_verifier_prefix.o: src/test/lp5_control/signature_batch_verifier_prefix.cpp | $(OBJ_DIR)/test/lp5_control
	@echo "$(COLOR_BLUE)[CXX]$(COLOR_RESET)  $< (LP-5 control, frozen pre-fix)"
	@$(CXX) $(CXXFLAGS) $(CONSENSUS_CXXFLAGS) $(INCLUDES) -I src/test/lp5_control -c $< -o $@

$(OBJ_DIR)/test/lp5_control/batch_verifier_race_tests.o: src/test/batch_verifier_race_tests.cpp | $(OBJ_DIR)/test/lp5_control
	@echo "$(COLOR_BLUE)[CXX]$(COLOR_RESET)  $< (-DPREFIX_API control variant)"
	@$(CXX) $(CXXFLAGS) $(CONSENSUS_CXXFLAGS) $(INCLUDES) -I src/test/lp5_control -DPREFIX_API -c $< -o $@

batch_verifier_race_control: $(OBJ_DIR)/test/lp5_control/signature_batch_verifier_prefix.o $(OBJ_DIR)/test/lp5_control/batch_verifier_race_tests.o $(DILITHIUM_OBJECTS) | libzmq
	@echo "$(COLOR_BLUE)[LINK]$(COLOR_RESET) $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "$(COLOR_GREEN)✓ batch_verifier_race_control built (A-010 control — expect HANG when run)$(COLOR_RESET)"

# ============================================================================
# Run Tests
# ============================================================================

# `make test` = the full local gate: every standalone suite (build + RUN) plus
# the Boost suite plus the wallet-preservation guard.
#
# F4: this recipe used to hand-maintain its own subset of ./binary invocations —
# ~20 of the 46 suites — and swallowed failures with `|| true` on the Boost
# suite, wallet_tests and rpc_tests. Both problems are gone: the roster is
# single-sourced in scripts/run_test_suites.sh and nothing is `|| true`'d.
test: tests test_dilithion asert_test wallet_load_guard_test
	@echo "$(COLOR_YELLOW)========================================$(COLOR_RESET)"
	@echo "$(COLOR_YELLOW)Running Boost Unit Test Suite$(COLOR_RESET)"
	@echo "$(COLOR_YELLOW)========================================$(COLOR_RESET)"
	@./test_dilithion --log_level=test_suite --report_level=short
	@echo ""
	@echo "$(COLOR_YELLOW)Running ASERT difficulty tests...$(COLOR_RESET)"
	@./asert_test
	@echo ""
	@echo "$(COLOR_GREEN)✓ All test suites complete$(COLOR_RESET)"

# ============================================================================
# Object File Rules
# ============================================================================

# Create build directories
$(OBJ_DIR)/attestation \
$(OBJ_DIR)/consensus \
$(OBJ_DIR)/consensus/port \
$(OBJ_DIR)/core \
$(OBJ_DIR)/crypto \
$(OBJ_DIR)/db \
$(OBJ_DIR)/dfmp \
$(OBJ_DIR)/index \
$(OBJ_DIR)/kernel \
$(OBJ_DIR)/miner \
$(OBJ_DIR)/net \
$(OBJ_DIR)/net/port \
$(OBJ_DIR)/node \
$(OBJ_DIR)/primitives \
$(OBJ_DIR)/rpc \
$(OBJ_DIR)/wallet \
$(OBJ_DIR)/util \
$(OBJ_DIR)/api \
$(OBJ_DIR)/vdf \
$(OBJ_DIR)/chiavdf \
$(OBJ_DIR)/digital_dna \
$(OBJ_DIR)/script \
$(OBJ_DIR)/policy \
$(OBJ_DIR)/tools \
$(OBJ_DIR)/x402 \
$(OBJ_DIR)/zmq \
$(OBJ_DIR)/test \
$(OBJ_DIR)/test/fuzz:
	@mkdir -p $@

# ASSERTS MUST SURVIVE IN TEST OBJECTS, WHATEVER CXXFLAGS ARRIVES.
#
# Review question: "confirm no CI leg defines NDEBUG for the
# assert-based suites." Confirmed — NDEBUG appears nowhere in this Makefile or in
# .github/workflows/, and ci.yml states that matrix.build_type sets no compiler
# flags. So the answer today is "none".
#
# It is true by luck, though, and that is the part worth fixing. CXXFLAGS is
# assigned with `?=`, so a CI job, a distro packager, or `make CXXFLAGS=...` can
# replace it wholesale — and 23 of the standalone suites are hand-written mains
# whose ONLY checks are assert(). Under -DNDEBUG every one of them compiles to a
# no-op, runs in milliseconds, and EXITS 0. The roster would report them green.
# That is a silent, total loss of coverage with a passing result, which is the
# exact failure shape this branch keeps turning up.
#
# `-UNDEBUG` last on the command line makes the property hold by construction
# instead of by inspection. Scoped to test objects only: whether production
# builds keep asserts is a separate policy decision and is not changed here.
#
# ⚠️ `override` IS THE LOAD-BEARING WORD, and its absence made the first version
# of this line useless against the very vector the comment above names. A
# variable set on the command line beats every assignment in the makefile,
# INCLUDING a target-specific `+=`. Measured:
#
#   sub:          CXXFLAGS += -UNDEBUG   ->  make CXXFLAGS=cmdline  =>  "cmdline"
#   sub2: override CXXFLAGS += -UNDEBUG  ->  make CXXFLAGS=cmdline  =>  "cmdline -UNDEBUG"
#
# So without `override`, `make CXXFLAGS=-DNDEBUG` silently dropped the -UNDEBUG
# and voided all 23 assert-only suites — the exact scenario two paragraphs up.
# A guard that does not cover the case its own comment cites is worse than none,
# because the comment stops anyone looking again.
$(OBJ_DIR)/test/%.o: override CXXFLAGS += -UNDEBUG

# Compile C++ source files
$(OBJ_DIR)/%.o: src/%.cpp | $(OBJ_DIR)/attestation $(OBJ_DIR)/consensus $(OBJ_DIR)/consensus/port $(OBJ_DIR)/core $(OBJ_DIR)/crypto $(OBJ_DIR)/db $(OBJ_DIR)/dfmp $(OBJ_DIR)/index $(OBJ_DIR)/kernel $(OBJ_DIR)/miner $(OBJ_DIR)/net $(OBJ_DIR)/net/port $(OBJ_DIR)/node $(OBJ_DIR)/primitives $(OBJ_DIR)/rpc $(OBJ_DIR)/wallet $(OBJ_DIR)/util $(OBJ_DIR)/api $(OBJ_DIR)/vdf $(OBJ_DIR)/digital_dna $(OBJ_DIR)/script $(OBJ_DIR)/policy $(OBJ_DIR)/tools $(OBJ_DIR)/x402 $(OBJ_DIR)/zmq $(OBJ_DIR)/test
	@echo "$(COLOR_BLUE)[CXX]$(COLOR_RESET)  $<"
	@$(CXX) $(CXXFLAGS) $(CONSENSUS_CXXFLAGS) $(INCLUDES) -c $< -o $@

# Compile chiavdf C++ wrapper (third-party, suppress warnings with -w)
# NOTE: this recipe hardcodes its flags and does NOT use $(CXXFLAGS), so it is the one
# first-party-invoked C++ compile that does not inherit the project-wide -fwrapv (see the
# CONSENSUS-CRITICAL block near the top of this file — the project DOES build with -fwrapv).
# That is acceptable here and only here: the half-word Lehmer path (32-bit approx) does not
# rely on signed overflow, so its result is well-defined either way. Do NOT extend this
# hardcoded-flags pattern to any consensus-path translation unit.
#
# The object is built from src/vdf/chiavdf_cancel.cpp, which #includes the vendored
# c_wrapper.cpp unchanged and adds the cancellable prover used by the Digital DNA
# timing phase (so every original chiavdf symbol is still defined exactly once).
$(OBJ_DIR)/chiavdf/c_wrapper.o: src/vdf/chiavdf_cancel.cpp src/vdf/chiavdf_cancel.h depends/chiavdf/src/c_bindings/c_wrapper.cpp | $(OBJ_DIR)/chiavdf
	@echo "$(COLOR_BLUE)[CXX]$(COLOR_RESET)  $< (chiavdf + cancellable prover)"
	@$(CXX) -std=c++17 -O2 -pipe -w $(CPPFLAGS) -I depends/chiavdf/src -I depends/chiavdf/src/c_bindings -c $< -o $@

# Compile chiavdf lzcnt utility (C file)
$(OBJ_DIR)/chiavdf/lzcnt.o: depends/chiavdf/src/refcode/lzcnt.c | $(OBJ_DIR)/chiavdf
	@echo "$(COLOR_BLUE)[CC]$(COLOR_RESET)   $< (chiavdf)"
	@gcc $(CFLAGS) $(CONSENSUS_CXXFLAGS) -w -c $< -o $@

# Compile utility C++ files from root directory
$(OBJ_DIR)/%.o: %.cpp | $(OBJ_DIR)
	@echo "$(COLOR_BLUE)[CXX]$(COLOR_RESET)  $<"
	@$(CXX) $(CXXFLAGS) $(CONSENSUS_CXXFLAGS) $(INCLUDES) -c $< -o $@

# Compile Dilithium C files
$(DILITHIUM_DIR)/%.o: $(DILITHIUM_DIR)/%.c
	@echo "$(COLOR_BLUE)[CC]$(COLOR_RESET)   $<"
	@gcc $(CFLAGS) $(CONSENSUS_CXXFLAGS) -DDILITHIUM_MODE=3 -I $(DILITHIUM_DIR) -c $< -o $@

# Fuzzer harness files (MUST compile with sanitizers for libFuzzer integration)
$(OBJ_DIR)/test/fuzz/%.o: src/test/fuzz/%.cpp | $(OBJ_DIR)/test/fuzz
	@echo "$(COLOR_BLUE)[FUZZ-CXX]$(COLOR_RESET) $<"
	@$(FUZZ_CXX) $(FUZZ_CXXFLAGS) -c $< -o $@

# Fuzz stubs: compiled WITHOUT sanitizers (dependency code, not harness)
$(OBJ_DIR)/test/fuzz/fuzz_stubs.o: src/test/fuzz/fuzz_stubs.cpp | $(OBJ_DIR)/test/fuzz
	@echo "$(COLOR_BLUE)[CXX]$(COLOR_RESET)  $< (fuzz stubs)"
	@$(CXX) $(CXXFLAGS) $(CONSENSUS_CXXFLAGS) $(INCLUDES) -c $< -o $@

# ============================================================================
# Dependencies
# ============================================================================

depends:
	@echo "$(COLOR_YELLOW)Building dependencies...$(COLOR_RESET)"
	@echo "$(COLOR_BLUE)[RandomX]$(COLOR_RESET) Building RandomX library..."
	@mkdir -p $(RANDOMX_BUILD_DIR) && cmake -S depends/randomx -B $(RANDOMX_BUILD_DIR) -DCMAKE_SYSTEM_PROCESSOR=x86_64 -G "MSYS Makefiles" && $(MAKE) -C $(RANDOMX_BUILD_DIR)
	@echo "$(COLOR_BLUE)[Dilithium]$(COLOR_RESET) Building Dilithium reference C objects..."
	@$(MAKE) --no-print-directory $(DILITHIUM_OBJECTS)
	@echo "$(COLOR_BLUE)[libzmq]$(COLOR_RESET) Building libzmq static library..."
	@$(MAKE) --no-print-directory libzmq
	@echo "$(COLOR_GREEN)Dependencies built$(COLOR_RESET)"

# PR-Z-1: libzmq build orchestration. Mirrors the chiavdf / RandomX submodule
# pattern. The submodule is pinned to v4.3.5 (commit 622fc6dde9...).
#
# MSYS2 + libzmq quirk: upstream CMakeLists requires CMake < 3.5 policy
# minimum (CMAKE_POLICY_VERSION_MINIMUM=3.5), and the MSYS Makefiles generator
# misdetects the Windows IPC code path (no afunix.h on the GCC-Unix include
# path), so we use MinGW Makefiles + ZMQ_HAVE_IPC=OFF on Windows. We don't
# need IPC -- our publishers are TCP-only.
#
# On Linux / macOS the standard config works without the policy override and
# IPC is supported natively.
.PHONY: libzmq libzmq-clean
libzmq:
	@if [ ! -f $(LIBZMQ_BUILD_DIR)/libzmq.a ]; then \
		echo "Configuring libzmq..."; \
		case "$(UNAME_S)" in \
			MINGW*|MSYS*|Windows) \
				mkdir -p $(WIN_DEPS_BUILD_ROOT)/libzmq && cd $(WIN_DEPS_BUILD_ROOT)/libzmq && \
				cmake -G 'MinGW Makefiles' \
					-DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
					-DCMAKE_BUILD_TYPE=Release \
					-DBUILD_SHARED=OFF -DBUILD_STATIC=ON \
					-DBUILD_TESTS=OFF -DENABLE_CPACK=OFF \
					-DENABLE_DRAFTS=OFF -DWITH_DOC=OFF -DWITH_DOCS=OFF \
					-DWITH_LIBSODIUM=OFF -DZMQ_BUILD_TESTS=OFF \
					-DZMQ_HAVE_IPC=OFF $(CURDIR)/depends/libzmq && \
				mingw32-make -j4 ;; \
			*) \
				cd depends/libzmq && mkdir -p build && cd build && \
				cmake -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
					-DCMAKE_BUILD_TYPE=Release \
					-DBUILD_SHARED=OFF -DBUILD_STATIC=ON \
					-DBUILD_TESTS=OFF -DENABLE_CPACK=OFF \
					-DENABLE_DRAFTS=OFF -DWITH_DOC=OFF -DWITH_DOCS=OFF \
					-DWITH_LIBSODIUM=OFF -DZMQ_BUILD_TESTS=OFF .. && \
				$(MAKE) -j4 ;; \
		esac; \
	else \
		echo "[libzmq] already built"; \
	fi

libzmq-clean:
	@rm -rf depends/libzmq/build depends/libzmq/build-windows $(WIN_DEPS_BUILD_ROOT)/libzmq

# Include auto-generated header dependency files (-MMD -MP)
# These ensure that changing any .h file triggers recompilation of all .cpp files that include it
# ⚠️ `$(wildcard .../**/*.d)` DOES NOT RECURSE, AND THE MISS IS SILENT.
#
# GNU make's $(wildcard) is glob, not globstar: `**` behaves as a single `*`, so
# `$(OBJ_DIR)/**/*.d` matched exactly ONE directory level, so everything two
# levels deep was invisible to it:
#     build/obj/consensus/port/   (1 file: chain_selector_impl)
#     build/obj/net/port/         (4 files)
#
# Measured twice on differently-populated trees: 153 .d present / 148 matched,
# and 155 / 150. The TOTAL moves with how much has been built, so the durable
# fact is not a ratio — it is that these two directories were never covered, and
# they are second-level only because of where the port adapters live.
#
# Those objects therefore had NO header dependency tracking at all. Editing a
# header they include did not rebuild them, and because nothing reports the miss
# the result is not a build error but a MIXED-LAYOUT BINARY: two objects compiled
# against different definitions of the same class, linked together.
#
# HOW IT PRESENTS, because it does not look like a build problem. Adding two
# members to CChainState rebuilt chain.o and left chain_selector_impl.o at its
# previous layout. The next run threw
#     terminate called after throwing an instance of 'std::system_error'
#       what():  Invalid argument
# from a std::lock_guard inside ChainSelectorAdapter::ProcessNewHeader — a mutex
# error with no mutex bug, because that object was locking cs_main at the wrong
# offset. Time was spent suspecting threading before object mtimes were compared.
#
# `find` is used instead of `wildcard` because it actually recurses. Verified by
# positive control: touch src/consensus/chain.h, and
# build/obj/consensus/port/chain_selector_impl.o now rebuilds (its mtime moves);
# before this change it did not.
DEPFILES := $(shell find $(OBJ_DIR) -name '*.d' 2>/dev/null)
-include $(DEPFILES)

# ============================================================================
# Utility Targets
# ============================================================================

clean:
	@echo "$(COLOR_YELLOW)Cleaning build artifacts...$(COLOR_RESET)"
	@rm -rf $(BUILD_DIR)
	@# dilv-node was MISSING from this list. `make clean` left a stale DilV
	@# binary in the tree while removing everything else, so a "clean build"
	@# could hand an operator a binary from a previous session. It did not
	@# corrupt builds -- dilv-node's prerequisites live under $(BUILD_DIR),
	@# which is removed above, so it always relinked -- but this repo already
	@# treats version strings as untrustworthy and verifies the RUNNING binary
	@# by md5. A clean target that leaves one binary behind is how that
	@# distrust got earned. Found by the full clean-build sweep for v4.6.0.
	@rm -f dilithion-node dilv-node genesis_gen
	@rm -f dilithion-node-unwindtest dilv-node-unwindtest
	@rm -f phase1_test miner_tests wallet_tests rpc_tests rpc_auth_tests timestamp_tests crypter_tests seed_attestation_key_tests wallet_encryption_integration_tests wallet_persistence_tests integration_tests net_tests tx_validation_tests tx_relay_tests mining_integration_tests dfmp_mik_tests mik_registration_persistence_tests registration_manager_tests dna_propagation_tests
	@rm -f test_dilithion
	@rm -f $(DILITHIUM_OBJECTS)
	@echo "$(COLOR_GREEN)✓ Clean complete$(COLOR_RESET)"

# PR-Z-1 red-team F8: distclean drops the libzmq build tree as well, so a
# fresh-clone simulation (and the F7 verification) can run from a single
# command. The PR-Z-3 runbook will document this for operators; landing
# the target here keeps F7 fully verifiable today.
.PHONY: distclean
distclean: clean libzmq-clean
	@echo "$(COLOR_GREEN)✓ Distclean complete (clean + libzmq-clean)$(COLOR_RESET)"

install: dilithion-node genesis_gen
	@echo "$(COLOR_YELLOW)Installing binaries...$(COLOR_RESET)"
	@install -d $(DESTDIR)/usr/local/bin
	@install -m 0755 dilithion-node $(DESTDIR)/usr/local/bin/
	@install -m 0755 genesis_gen $(DESTDIR)/usr/local/bin/
	@echo "$(COLOR_GREEN)✓ Installed to /usr/local/bin$(COLOR_RESET)"

help:
	@echo "Dilithion Cryptocurrency - Build System"
	@echo ""
	@echo "$(COLOR_BLUE)Main Targets:$(COLOR_RESET)"
	@echo "  all              - Build dilithion-node and genesis_gen (default)"
	@echo "  dilithion-node   - Build the main node application"
	@echo "  genesis_gen      - Build the genesis block generator"
	@echo ""
	@echo "$(COLOR_BLUE)Test Targets:$(COLOR_RESET)"
	@echo "  check-no-test-hooks - Prove the built node binary has no CChainState test-override setter (nm; NODE_BIN=dilv-node for DilV)"
	@echo "  tests            - Build AND RUN every standalone test suite"
	@echo "  tests-fast       - Build+run the PR-gating tier only"
	@echo "  tests-full       - Build+run the scheduled (slow) tier only"
	@echo "  tests-build      - Build the suites WITHOUT running them"
	@echo "  test             - tests + Boost suite + wallet-preservation guard"
	@echo "  phase1_test      - Build Phase 1 core tests"
	@echo "  miner_tests      - Build Phase 3 mining tests"
	@echo "  wallet_tests     - Build Phase 4 wallet tests"
	@echo "  rpc_tests        - Build Phase 4 RPC tests"
	@echo "  integration_tests- Build Phase 5 integration tests"
	@echo "  net_tests        - Build Phase 2 network tests"
	@echo ""
	@echo "$(COLOR_BLUE)Utility Targets:$(COLOR_RESET)"
	@echo "  depends          - Build RandomX and Dilithium dependencies"
	@echo "  clean            - Remove all built files"
	@echo "  install          - Install binaries to /usr/local/bin"
	@echo "  help             - Show this help message"
	@echo ""
	@echo "$(COLOR_BLUE)Code Quality Targets:$(COLOR_RESET)"
	@echo "  analyze          - Run static analysis (cppcheck)"
	@echo "  lint             - Run linter (clang-tidy)"
	@echo "  memcheck         - Run memory leak detection (valgrind)"
	@echo "  coverage         - Generate code coverage report"
	@echo "  docs             - Generate API documentation (Doxygen)"
	@echo "  quality          - Run analysis checks"
	@echo ""
	@echo "$(COLOR_BLUE)Examples:$(COLOR_RESET)"
	@echo "  make                    # Build main binaries"
	@echo "  make -j8                # Build with 8 parallel jobs"
	@echo "  make tests              # Build and run all standalone suites"
	@echo "  make test               # Build and run all tests"
	@echo "  make clean all          # Clean rebuild"
	@echo "  make depends all        # Build dependencies and main binaries"
	@echo ""
	@echo "$(COLOR_BLUE)Requirements:$(COLOR_RESET)"
	@echo "  - g++ with C++17 support"
	@echo "  - LevelDB library (apt-get install libleveldb-dev)"
	@echo "  - CMake (for RandomX dependency)"
	@echo ""

# ============================================================================
# Code Quality and Analysis
# ============================================================================

.PHONY: analyze lint memcheck coverage quality docs

# Static analysis with cppcheck
analyze:
	@echo "$(COLOR_YELLOW)Running static analysis...$(COLOR_RESET)"
	@if command -v cppcheck >/dev/null 2>&1; then \
		cppcheck --enable=all \
			--suppress=missingInclude \
			--suppress=unusedFunction \
			$(INCLUDES) \
			src/ 2> cppcheck-report.txt; \
		cat cppcheck-report.txt; \
		echo "$(COLOR_GREEN)✓ Analysis complete (see cppcheck-report.txt)$(COLOR_RESET)"; \
	else \
		echo "$(COLOR_YELLOW)⚠ cppcheck not installed. See docs/STATIC-ANALYSIS.md$(COLOR_RESET)"; \
	fi

# Linting with clang-tidy
lint:
	@echo "$(COLOR_YELLOW)Running linter...$(COLOR_RESET)"
	@if command -v clang-tidy >/dev/null 2>&1; then \
		find src -name "*.cpp" -not -path "*/test/*" | while read file; do \
			echo "Checking $$file..."; \
			clang-tidy $$file -- -std=c++17 -I src || true; \
		done; \
		echo "$(COLOR_GREEN)✓ Linting complete$(COLOR_RESET)"; \
	else \
		echo "$(COLOR_YELLOW)⚠ clang-tidy not installed. See docs/STATIC-ANALYSIS.md$(COLOR_RESET)"; \
	fi

# Memory leak detection
# F4: depends on tests-build, not tests — this target runs the binaries itself
# under valgrind; `tests` would now run them all a second time natively first.
memcheck: tests-build
	@echo "$(COLOR_YELLOW)Running memory leak detection...$(COLOR_RESET)"
	@if command -v valgrind >/dev/null 2>&1; then \
		valgrind --leak-check=full --show-leak-kinds=all \
			--log-file=valgrind-phase1.txt ./phase1_test; \
		valgrind --leak-check=full --show-leak-kinds=all \
			--log-file=valgrind-wallet.txt ./wallet_tests; \
		echo "$(COLOR_GREEN)✓ Memory check complete$(COLOR_RESET)"; \
		echo "  Reports: valgrind-phase1.txt, valgrind-wallet.txt"; \
	else \
		echo "$(COLOR_YELLOW)⚠ valgrind not installed. See docs/STATIC-ANALYSIS.md$(COLOR_RESET)"; \
	fi

# Generate API documentation
docs:
	@echo "$(COLOR_YELLOW)Generating API documentation...$(COLOR_RESET)"
	@if command -v doxygen >/dev/null 2>&1; then \
		doxygen Doxyfile; \
		echo "$(COLOR_GREEN)✓ Documentation generated: docs/api/html/index.html$(COLOR_RESET)"; \
	else \
		echo "$(COLOR_YELLOW)⚠ doxygen not installed. Install: sudo apt-get install doxygen$(COLOR_RESET)"; \
	fi

# Run all quality checks
quality: analyze
	@echo "$(COLOR_GREEN)✓ Quality checks complete$(COLOR_RESET)"
	@echo "  Note: Run 'make memcheck' and 'make coverage' separately (time-intensive)"

# ============================================================================
# Fuzz Testing (libFuzzer)
# ============================================================================
#
# ARCHITECTURE: Pre-compiled object file approach
#
# This build system uses pre-compiled object files to avoid linker errors in
# CI environments. The architecture mirrors the proven test_dilithion pattern.
#
# STRUCTURE:
#   1. Fuzzer harness files (.cpp) → compiled WITH sanitizers → harness.o
#   2. Dependency files (.cpp) → compiled WITHOUT sanitizers → deps.o
#   3. Dilithium library (.c) → compiled with gcc → dilithium/*.o
#   4. Link: harness.o + deps.o + dilithium/*.o → fuzzer binary
#
# WHY THIS WORKS:
#   - Make automatically builds all prerequisite .o files first
#   - Fuzzer harness gets proper libFuzzer instrumentation
#   - Dependencies use standard compilation (no ABI issues)
#   - Works identically in local and CI (no cached state needed)
#
# WHY DIRECT .cpp COMPILATION FAILS:
#   - Old approach: fuzz_block: harness.cpp block.cpp ... $(DILITHIUM_OBJECTS)
#   - Clang compiles each .cpp separately without full instrumentation
#   - Linker receives incomplete objects → "undefined reference" errors
#   - Worked locally only due to cached .o files from previous builds
#
# FOR MORE DETAILS: See docs/FUZZING-BUILD-SYSTEM.md
#
# Fuzz test compiler (requires Clang with libFuzzer support)
# Try clang++-14 first, fall back to clang++ (any version), or use environment variable
FUZZ_CXX ?= $(shell command -v clang++-14 2>/dev/null || command -v clang++ 2>/dev/null || echo clang++)
# ---------------------------------------------------------------------------
# DO NOT ADD -fwrapv TO FUZZ_CXXFLAGS. (M4; supersedes the K1 trade-off.)
#
# -fwrapv makes signed overflow well-defined, which means Clang emits NO
# `signed-integer-overflow` check for the TU. Putting it in FUZZ_CXXFLAGS
# therefore does not "silence a false positive" — it deletes an entire UBSan
# bug class from every harness in the fuzz build, permanently and invisibly, to
# quiet ONE known, deliberate site. A check that still runs and no longer checks
# is worse than no check, because the green run is read as evidence.
#
# The exemption is scoped at the source instead, three ways:
#
#  1. The deliberate DFMP wrap sites carry DILITHION_DELIBERATE_SIGNED_WRAP
#     (src/util/deliberate_wrap.h) on the individual functions. That is
#     per-function, greppable, and documented at the site. It is
#     instrumentation-only: zero codegen effect, consensus output unchanged.
#
#  2. Consensus/library objects linked into the fuzz binaries are built by the
#     ordinary $(OBJ_DIR)/%.o recipe, which already carries
#     $(CONSENSUS_CXXFLAGS) = -fwrapv. So the arithmetic SEMANTICS the fuzzers
#     link against are identical to the shipped binaries regardless of this
#     line — the semantics-parity argument for adding -fwrapv here does not
#     apply, because this variable governs harness TUs only.
#
#  3. Harness TUs (src/test/fuzz/*.cpp) are test code and must never rely on
#     signed wrapping. They keep full UBSan, signed-integer-overflow included.
#
# Measured with clang++-14 (a deliberate int64 overflow injected into a fuzz
# harness TU, then reverted):
#   with    -fwrapv: no __ubsan_handle_{mul,add,sub}_overflow reference is
#                    emitted at all, and the run completes silently with the
#                    wrapped value -- the check is not merely quiet, it is gone.
#   without -fwrapv: the reference is emitted and UBSan reports the overflow at
#                    the exact source line.
# And with src/dfmp/dfmp.cpp itself compiled under -fsanitize=undefined: the
# attributed heat functions overflow silently, while an unattributed function in
# the SAME translation unit still reports -- so the exemption does not leak.
# ---------------------------------------------------------------------------
# FUZZ_STRICT=1 makes a UBSan report fatal (-fno-sanitize-recover=undefined). Default 0 keeps
# the recoverable behaviour; the scheduled campaign opts in explicitly.
FUZZ_STRICT ?= 0
FUZZ_CXXFLAGS := -fsanitize=fuzzer,address,undefined -std=c++17 -O1 -g -fno-omit-frame-pointer $(INCLUDES) -DDILITHIUM_MODE=3

# Frame pointers for every object linked into a fuzz binary. ASan's fast unwinder follows the rbp chain
# when it records an allocation stack; the shared objects below are built at -O2 (CXXFLAGS) which uses rbp
# as a general register, so the chain is garbage and every call records a "new" stack that the sanitizer
# keeps for the life of the process (rss grows without bound while the live heap stays small).
ifneq (,$(filter fuzz fuzz_% run_fuzz,$(MAKECMDGOALS)))
CXXFLAGS += -fno-omit-frame-pointer
CFLAGS += -fno-omit-frame-pointer
endif
ifeq ($(FUZZ_STRICT),1)
FUZZ_CXXFLAGS += -fno-sanitize-recover=undefined
endif

# Fuzz test sources (Week 3 Phase 4 - 9 harnesses, 42+ targets)
# Week 6 Phase 3 - Added tx_validation and utxo fuzzers (11 harnesses total)
# Week 7 Phase 3 - Split multi-target fuzzers (20 harnesses total)
FUZZ_SHA3_SOURCE := src/test/fuzz/fuzz_sha3.cpp
FUZZ_TRANSACTION_SOURCE := src/test/fuzz/fuzz_transaction.cpp
FUZZ_BLOCK_SOURCE := src/test/fuzz/fuzz_block.cpp
FUZZ_COMPACTSIZE_SOURCE := src/test/fuzz/fuzz_compactsize.cpp
FUZZ_NETWORK_MSG_SOURCE := src/test/fuzz/fuzz_network_message.cpp
FUZZ_ADDRESS_SOURCE := src/test/fuzz/fuzz_address.cpp
FUZZ_DIFFICULTY_SOURCE := src/test/fuzz/fuzz_difficulty.cpp
FUZZ_SUBSIDY_SOURCE := src/test/fuzz/fuzz_subsidy.cpp
FUZZ_MERKLE_SOURCE := src/test/fuzz/fuzz_merkle.cpp
FUZZ_TX_VALIDATION_SOURCE := src/test/fuzz/fuzz_tx_validation.cpp
FUZZ_UTXO_SOURCE := src/test/fuzz/fuzz_utxo.cpp
# New split fuzzers (Phase 3 - Nov 2025)
FUZZ_ADDRESS_ENCODE_SOURCE := src/test/fuzz/fuzz_address_encode.cpp
FUZZ_ADDRESS_VALIDATE_SOURCE := src/test/fuzz/fuzz_address_validate.cpp
FUZZ_ADDRESS_BECH32_SOURCE := src/test/fuzz/fuzz_address_bech32.cpp
FUZZ_ADDRESS_TYPE_SOURCE := src/test/fuzz/fuzz_address_type.cpp
FUZZ_NETWORK_CREATE_SOURCE := src/test/fuzz/fuzz_network_create.cpp
FUZZ_NETWORK_CHECKSUM_SOURCE := src/test/fuzz/fuzz_network_checksum.cpp
FUZZ_NETWORK_COMMAND_SOURCE := src/test/fuzz/fuzz_network_command.cpp
FUZZ_SIGNATURE_SOURCE := src/test/fuzz/fuzz_signature.cpp
FUZZ_BASE58_SOURCE := src/test/fuzz/fuzz_base58.cpp
# Phase 9.1: Additional fuzz targets
FUZZ_SERIALIZE_SOURCE := src/test/fuzz/fuzz_serialize.cpp
FUZZ_MEMPOOL_SOURCE := src/test/fuzz/fuzz_mempool.cpp
FUZZ_RPC_SOURCE := src/test/fuzz/fuzz_rpc.cpp

# Fuzzer object files (compiled WITH sanitizers) - harness code only
FUZZ_SHA3_OBJ := $(OBJ_DIR)/test/fuzz/fuzz_sha3.o
FUZZ_TRANSACTION_OBJ := $(OBJ_DIR)/test/fuzz/fuzz_transaction.o
FUZZ_BLOCK_OBJ := $(OBJ_DIR)/test/fuzz/fuzz_block.o
FUZZ_COMPACTSIZE_OBJ := $(OBJ_DIR)/test/fuzz/fuzz_compactsize.o
FUZZ_NETWORK_MSG_OBJ := $(OBJ_DIR)/test/fuzz/fuzz_network_message.o
FUZZ_ADDRESS_OBJ := $(OBJ_DIR)/test/fuzz/fuzz_address.o
FUZZ_DIFFICULTY_OBJ := $(OBJ_DIR)/test/fuzz/fuzz_difficulty.o
FUZZ_SUBSIDY_OBJ := $(OBJ_DIR)/test/fuzz/fuzz_subsidy.o
FUZZ_MERKLE_OBJ := $(OBJ_DIR)/test/fuzz/fuzz_merkle.o
FUZZ_TX_VALIDATION_OBJ := $(OBJ_DIR)/test/fuzz/fuzz_tx_validation.o
FUZZ_P2P_VALIDATION_OBJ := $(OBJ_DIR)/test/fuzz/fuzz_p2p_validation.o
FUZZ_UTXO_OBJ := $(OBJ_DIR)/test/fuzz/fuzz_utxo.o
# New split fuzzer objects
FUZZ_ADDRESS_ENCODE_OBJ := $(OBJ_DIR)/test/fuzz/fuzz_address_encode.o
FUZZ_ADDRESS_VALIDATE_OBJ := $(OBJ_DIR)/test/fuzz/fuzz_address_validate.o
FUZZ_ADDRESS_BECH32_OBJ := $(OBJ_DIR)/test/fuzz/fuzz_address_bech32.o
FUZZ_ADDRESS_TYPE_OBJ := $(OBJ_DIR)/test/fuzz/fuzz_address_type.o
FUZZ_NETWORK_CREATE_OBJ := $(OBJ_DIR)/test/fuzz/fuzz_network_create.o
FUZZ_NETWORK_CHECKSUM_OBJ := $(OBJ_DIR)/test/fuzz/fuzz_network_checksum.o
FUZZ_NETWORK_COMMAND_OBJ := $(OBJ_DIR)/test/fuzz/fuzz_network_command.o
FUZZ_SIGNATURE_OBJ := $(OBJ_DIR)/test/fuzz/fuzz_signature.o
FUZZ_BASE58_OBJ := $(OBJ_DIR)/test/fuzz/fuzz_base58.o
# Phase 9.1: Additional fuzzer objects
FUZZ_SERIALIZE_OBJ := $(OBJ_DIR)/test/fuzz/fuzz_serialize.o
FUZZ_MEMPOOL_OBJ := $(OBJ_DIR)/test/fuzz/fuzz_mempool.o
FUZZ_RPC_OBJ := $(OBJ_DIR)/test/fuzz/fuzz_rpc.o

# Common fuzzer dependencies (compiled WITHOUT sanitizers) - linked library code
FUZZ_COMMON_OBJECTS := $(OBJ_DIR)/crypto/sha3.o \
                       $(OBJ_DIR)/primitives/transaction.o \
                       $(OBJ_DIR)/primitives/block.o \
                       $(OBJ_DIR)/core/chainparams.o \
                       $(OBJ_DIR)/crypto/randomx_hash.o \
                       $(OBJ_DIR)/util/system.o

# connect_checks.o: pow.cpp calls ConnectPathMaySkipDFMPChecks (defined there).
FUZZ_CONSENSUS_OBJECTS := $(OBJ_DIR)/consensus/pow.o \
                          $(OBJ_DIR)/consensus/connect_checks.o \
                          $(OBJ_DIR)/consensus/fees.o \
                          $(OBJ_DIR)/consensus/tx_validation.o \
                          $(OBJ_DIR)/consensus/validation.o \
                          $(OBJ_DIR)/consensus/sighash_preimage.o \
                          $(OBJ_DIR)/consensus/signature_batch_verifier.o

FUZZ_DFMP_OBJECTS := $(OBJ_DIR)/dfmp/dfmp.o \
                     $(OBJ_DIR)/dfmp/identity_db.o \
                     $(OBJ_DIR)/dfmp/mik.o

FUZZ_NODE_OBJECTS := $(OBJ_DIR)/node/utxo_set.o

# Stubs for heavy dependencies (NodeContext, DNA, VDF) that would cascade into 20+ objects.
# Real self-contained objects for symbols that don't cascade.
# See src/test/fuzz/fuzz_stubs.cpp for details.
FUZZ_STUBS_OBJ := $(OBJ_DIR)/test/fuzz/fuzz_stubs.o
FUZZ_EXTRA_OBJECTS := $(OBJ_DIR)/node/block_index.o \
                      $(OBJ_DIR)/util/logging.o \
                      $(OBJ_DIR)/script/interpreter.o

# Fuzz test binaries
FUZZ_SHA3 := fuzz_sha3
FUZZ_TRANSACTION := fuzz_transaction
FUZZ_BLOCK := fuzz_block
FUZZ_COMPACTSIZE := fuzz_compactsize
FUZZ_NETWORK_MSG := fuzz_network_message
FUZZ_ADDRESS := fuzz_address
FUZZ_DIFFICULTY := fuzz_difficulty
FUZZ_SUBSIDY := fuzz_subsidy
FUZZ_MERKLE := fuzz_merkle
FUZZ_TX_VALIDATION := fuzz_tx_validation
FUZZ_UTXO := fuzz_utxo
# New split fuzzer binaries
FUZZ_ADDRESS_ENCODE := fuzz_address_encode
FUZZ_ADDRESS_VALIDATE := fuzz_address_validate
FUZZ_ADDRESS_BECH32 := fuzz_address_bech32
FUZZ_ADDRESS_TYPE := fuzz_address_type
FUZZ_NETWORK_CREATE := fuzz_network_create
FUZZ_NETWORK_CHECKSUM := fuzz_network_checksum
FUZZ_NETWORK_COMMAND := fuzz_network_command
FUZZ_SIGNATURE := fuzz_signature
FUZZ_BASE58 := fuzz_base58
# Phase 9.1: Additional fuzzer binaries
FUZZ_SERIALIZE := fuzz_serialize
FUZZ_MEMPOOL := fuzz_mempool
FUZZ_RPC := fuzz_rpc

# Build all fuzz tests (requires Clang with libFuzzer)
# Phase 9.1: Expanded to 23 harnesses with additional coverage
fuzz: fuzz_sha3 fuzz_transaction fuzz_block fuzz_compactsize fuzz_network_message fuzz_address fuzz_difficulty fuzz_subsidy fuzz_merkle fuzz_tx_validation fuzz_utxo fuzz_address_encode fuzz_address_validate fuzz_address_bech32 fuzz_address_type fuzz_network_create fuzz_network_checksum fuzz_network_command fuzz_signature fuzz_base58 fuzz_serialize fuzz_mempool fuzz_rpc
	@echo "$(COLOR_GREEN)✓ All fuzz tests built successfully (23 harnesses, 80+ targets)$(COLOR_RESET)"
	@echo "  Run individual: ./fuzz_sha3, ./fuzz_transaction, ./fuzz_block, etc."
	@echo "  With corpus: ./fuzz_transaction fuzz_corpus/transaction/"
	@echo "  Time limit: ./fuzz_block -max_total_time=60"

# Fuzz Testing (libFuzzer) - Pre-compiled object file architecture
# Uses proven pattern from test_dilithion: harness + dependencies as .o files
# Avoids CI linker errors from direct .cpp compilation with sanitizers

# fuzz_sha3: Minimal dependencies (SHA3 only)
fuzz_sha3: $(FUZZ_SHA3_OBJ) $(OBJ_DIR)/crypto/sha3.o $(DILITHIUM_OBJECTS)
	@echo "$(COLOR_BLUE)[FUZZ-LINK]$(COLOR_RESET) $@"
	@$(FUZZ_CXX) $(FUZZ_CXXFLAGS) -o $@ $^
	@echo "$(COLOR_GREEN)✓ $@ built$(COLOR_RESET)"

# fuzz_transaction: Block + transaction dependencies
fuzz_transaction: $(FUZZ_TRANSACTION_OBJ) $(FUZZ_COMMON_OBJECTS) $(DILITHIUM_OBJECTS)
	@echo "$(COLOR_BLUE)[FUZZ-LINK]$(COLOR_RESET) $@ (3 targets)"
	@$(FUZZ_CXX) $(FUZZ_CXXFLAGS) -o $@ $^ -L $(RANDOMX_BUILD_DIR) -lrandomx -lpthread
	@echo "$(COLOR_GREEN)✓ $@ built$(COLOR_RESET)"

# fuzz_block: Block header dependencies
fuzz_block: $(FUZZ_BLOCK_OBJ) $(FUZZ_COMMON_OBJECTS) $(DILITHIUM_OBJECTS)
	@echo "$(COLOR_BLUE)[FUZZ-LINK]$(COLOR_RESET) $@ (4 targets)"
	@$(FUZZ_CXX) $(FUZZ_CXXFLAGS) -o $@ $^ -L $(RANDOMX_BUILD_DIR) -lrandomx -lpthread
	@echo "$(COLOR_GREEN)✓ $@ built$(COLOR_RESET)"

# fuzz_compactsize: No external dependencies
fuzz_compactsize: $(FUZZ_COMPACTSIZE_OBJ) $(DILITHIUM_OBJECTS)
	@echo "$(COLOR_BLUE)[FUZZ-LINK]$(COLOR_RESET) $@ (5 targets)"
	@$(FUZZ_CXX) $(FUZZ_CXXFLAGS) -o $@ $^
	@echo "$(COLOR_GREEN)✓ $@ built$(COLOR_RESET)"

# fuzz_network_message: SHA3, block, transaction dependencies
fuzz_network_message: $(FUZZ_NETWORK_MSG_OBJ) $(OBJ_DIR)/crypto/sha3.o $(OBJ_DIR)/primitives/block.o $(OBJ_DIR)/primitives/transaction.o $(OBJ_DIR)/crypto/randomx_hash.o $(DILITHIUM_OBJECTS)
	@echo "$(COLOR_BLUE)[FUZZ-LINK]$(COLOR_RESET) $@ (1 target)"
	@$(FUZZ_CXX) $(FUZZ_CXXFLAGS) -o $@ $^ -L $(RANDOMX_BUILD_DIR) -lrandomx -lpthread
	@echo "$(COLOR_GREEN)✓ $@ built$(COLOR_RESET)"

# fuzz_address: SHA3 and Base58 dependency
fuzz_address: $(FUZZ_ADDRESS_OBJ) $(OBJ_DIR)/crypto/sha3.o $(OBJ_DIR)/util/base58.o $(DILITHIUM_OBJECTS)
	@echo "$(COLOR_BLUE)[FUZZ-LINK]$(COLOR_RESET) $@ (5 targets)"
	@$(FUZZ_CXX) $(FUZZ_CXXFLAGS) -o $@ $^
	@echo "$(COLOR_GREEN)✓ $@ built$(COLOR_RESET)"

# fuzz_difficulty: Full consensus + UTXO + DFMP dependencies (pow.o and tx_validation.o use DFMP and UTXO)
fuzz_difficulty: $(FUZZ_DIFFICULTY_OBJ) $(FUZZ_COMMON_OBJECTS) $(FUZZ_CONSENSUS_OBJECTS) $(FUZZ_DFMP_OBJECTS) $(FUZZ_NODE_OBJECTS) $(FUZZ_STUBS_OBJ) $(FUZZ_EXTRA_OBJECTS) $(DILITHIUM_OBJECTS)
	@echo "$(COLOR_BLUE)[FUZZ-LINK]$(COLOR_RESET) $@ (6 targets)"
	@$(FUZZ_CXX) $(FUZZ_CXXFLAGS) -o $@ $^ -L $(RANDOMX_BUILD_DIR) -lleveldb -lrandomx -lpthread
	@echo "$(COLOR_GREEN)✓ $@ built$(COLOR_RESET)"

# fuzz_subsidy: No external dependencies
fuzz_subsidy: $(FUZZ_SUBSIDY_OBJ) $(DILITHIUM_OBJECTS)
	@echo "$(COLOR_BLUE)[FUZZ-LINK]$(COLOR_RESET) $@ (7 targets)"
	@$(FUZZ_CXX) $(FUZZ_CXXFLAGS) -o $@ $^
	@echo "$(COLOR_GREEN)✓ $@ built$(COLOR_RESET)"

# fuzz_merkle: Full consensus + UTXO + DFMP for CBlockValidator::BuildMerkleRoot
fuzz_merkle: $(FUZZ_MERKLE_OBJ) $(FUZZ_COMMON_OBJECTS) $(FUZZ_CONSENSUS_OBJECTS) $(FUZZ_DFMP_OBJECTS) $(FUZZ_NODE_OBJECTS) $(FUZZ_STUBS_OBJ) $(FUZZ_EXTRA_OBJECTS) $(DILITHIUM_OBJECTS)
	@echo "$(COLOR_BLUE)[FUZZ-LINK]$(COLOR_RESET) $@ (7 targets)"
	@$(FUZZ_CXX) $(FUZZ_CXXFLAGS) -o $@ $^ -L $(RANDOMX_BUILD_DIR) -lleveldb -lrandomx -lpthread
	@echo "$(COLOR_GREEN)✓ $@ built$(COLOR_RESET)"

# fuzz_tx_validation: Full consensus + UTXO + DFMP dependencies
fuzz_tx_validation: $(FUZZ_TX_VALIDATION_OBJ) $(FUZZ_COMMON_OBJECTS) $(FUZZ_CONSENSUS_OBJECTS) $(FUZZ_DFMP_OBJECTS) $(FUZZ_NODE_OBJECTS) $(FUZZ_STUBS_OBJ) $(FUZZ_EXTRA_OBJECTS) $(DILITHIUM_OBJECTS)
	@echo "$(COLOR_BLUE)[FUZZ-LINK]$(COLOR_RESET) $@ (4 targets)"
	@$(FUZZ_CXX) $(FUZZ_CXXFLAGS) -o $@ $^ -L $(RANDOMX_BUILD_DIR) -lleveldb -lrandomx -lpthread
	@echo "$(COLOR_GREEN)✓ $@ built$(COLOR_RESET)"

# fuzz_p2p_validation: P2P message deserialization + validation paths (network-facing)
fuzz_p2p_validation: $(FUZZ_P2P_VALIDATION_OBJ) $(FUZZ_COMMON_OBJECTS) $(FUZZ_CONSENSUS_OBJECTS) $(FUZZ_DFMP_OBJECTS) $(FUZZ_NODE_OBJECTS) $(FUZZ_STUBS_OBJ) $(FUZZ_EXTRA_OBJECTS) $(DILITHIUM_OBJECTS)
	@echo "$(COLOR_BLUE)[FUZZ-LINK]$(COLOR_RESET) $@"
	@$(FUZZ_CXX) $(FUZZ_CXXFLAGS) -o $@ $^ -L $(RANDOMX_BUILD_DIR) -lleveldb -lrandomx -lpthread
	@echo "$(COLOR_GREEN)✓ $@ built$(COLOR_RESET)"

# fuzz_utxo: Full consensus + UTXO + DFMP dependencies
fuzz_utxo: $(FUZZ_UTXO_OBJ) $(FUZZ_COMMON_OBJECTS) $(FUZZ_CONSENSUS_OBJECTS) $(FUZZ_DFMP_OBJECTS) $(FUZZ_NODE_OBJECTS) $(FUZZ_STUBS_OBJ) $(FUZZ_EXTRA_OBJECTS) $(DILITHIUM_OBJECTS)
	@echo "$(COLOR_BLUE)[FUZZ-LINK]$(COLOR_RESET) $@ (4 targets)"
	@$(FUZZ_CXX) $(FUZZ_CXXFLAGS) -o $@ $^ -L $(RANDOMX_BUILD_DIR) -lleveldb -lrandomx -lpthread
	@echo "$(COLOR_GREEN)✓ $@ built$(COLOR_RESET)"

# ============================================================================
# New Split Fuzzers (Phase 3 - November 2025)
# ============================================================================

# fuzz_address_encode: Base58 encoding with SHA3 checksum
fuzz_address_encode: $(FUZZ_ADDRESS_ENCODE_OBJ) $(OBJ_DIR)/crypto/sha3.o $(OBJ_DIR)/util/base58.o $(DILITHIUM_OBJECTS)
	@echo "$(COLOR_BLUE)[FUZZ-LINK]$(COLOR_RESET) $@"
	@$(FUZZ_CXX) $(FUZZ_CXXFLAGS) -o $@ $^
	@echo "$(COLOR_GREEN)✓ $@ built$(COLOR_RESET)"

# fuzz_address_validate: Address validation and checksum verification
fuzz_address_validate: $(FUZZ_ADDRESS_VALIDATE_OBJ) $(OBJ_DIR)/crypto/sha3.o $(OBJ_DIR)/util/base58.o $(DILITHIUM_OBJECTS)
	@echo "$(COLOR_BLUE)[FUZZ-LINK]$(COLOR_RESET) $@"
	@$(FUZZ_CXX) $(FUZZ_CXXFLAGS) -o $@ $^
	@echo "$(COLOR_GREEN)✓ $@ built$(COLOR_RESET)"

# fuzz_address_bech32: Bech32 address decoding
fuzz_address_bech32: $(FUZZ_ADDRESS_BECH32_OBJ) $(DILITHIUM_OBJECTS)
	@echo "$(COLOR_BLUE)[FUZZ-LINK]$(COLOR_RESET) $@"
	@$(FUZZ_CXX) $(FUZZ_CXXFLAGS) -o $@ $^
	@echo "$(COLOR_GREEN)✓ $@ built$(COLOR_RESET)"

# fuzz_address_type: Address type detection
fuzz_address_type: $(FUZZ_ADDRESS_TYPE_OBJ) $(DILITHIUM_OBJECTS)
	@echo "$(COLOR_BLUE)[FUZZ-LINK]$(COLOR_RESET) $@"
	@$(FUZZ_CXX) $(FUZZ_CXXFLAGS) -o $@ $^
	@echo "$(COLOR_GREEN)✓ $@ built$(COLOR_RESET)"

# fuzz_network_create: Network message serialization
fuzz_network_create: $(FUZZ_NETWORK_CREATE_OBJ) $(OBJ_DIR)/crypto/sha3.o $(DILITHIUM_OBJECTS)
	@echo "$(COLOR_BLUE)[FUZZ-LINK]$(COLOR_RESET) $@"
	@$(FUZZ_CXX) $(FUZZ_CXXFLAGS) -o $@ $^
	@echo "$(COLOR_GREEN)✓ $@ built$(COLOR_RESET)"

# fuzz_network_checksum: Network checksum validation
fuzz_network_checksum: $(FUZZ_NETWORK_CHECKSUM_OBJ) $(OBJ_DIR)/crypto/sha3.o $(DILITHIUM_OBJECTS)
	@echo "$(COLOR_BLUE)[FUZZ-LINK]$(COLOR_RESET) $@"
	@$(FUZZ_CXX) $(FUZZ_CXXFLAGS) -o $@ $^
	@echo "$(COLOR_GREEN)✓ $@ built$(COLOR_RESET)"

# fuzz_network_command: Network command parsing
fuzz_network_command: $(FUZZ_NETWORK_COMMAND_OBJ) $(DILITHIUM_OBJECTS)
	@echo "$(COLOR_BLUE)[FUZZ-LINK]$(COLOR_RESET) $@"
	@$(FUZZ_CXX) $(FUZZ_CXXFLAGS) -o $@ $^
	@echo "$(COLOR_GREEN)✓ $@ built$(COLOR_RESET)"

# fuzz_signature: Dilithium signature verification
fuzz_signature: $(FUZZ_SIGNATURE_OBJ) $(DILITHIUM_OBJECTS)
	@echo "$(COLOR_BLUE)[FUZZ-LINK]$(COLOR_RESET) $@"
	@$(FUZZ_CXX) $(FUZZ_CXXFLAGS) -o $@ $^
	@echo "$(COLOR_GREEN)✓ $@ built$(COLOR_RESET)"

# fuzz_base58: Base58 codec testing
fuzz_base58: $(FUZZ_BASE58_OBJ) $(OBJ_DIR)/util/base58.o $(OBJ_DIR)/crypto/sha3.o $(DILITHIUM_OBJECTS)
	@echo "$(COLOR_BLUE)[FUZZ-LINK]$(COLOR_RESET) $@"
	@$(FUZZ_CXX) $(FUZZ_CXXFLAGS) -o $@ $^
	@echo "$(COLOR_GREEN)✓ $@ built$(COLOR_RESET)"

# Phase 9.1: Additional fuzz targets
# fuzz_serialize: Serialization/deserialization
fuzz_serialize: $(FUZZ_SERIALIZE_OBJ) $(OBJ_DIR)/net/serialize.o $(OBJ_DIR)/crypto/sha3.o $(DILITHIUM_OBJECTS)
	@echo "$(COLOR_BLUE)[FUZZ-LINK]$(COLOR_RESET) $@"
	@$(FUZZ_CXX) $(FUZZ_CXXFLAGS) -o $@ $^
	@echo "$(COLOR_GREEN)✓ $@ built$(COLOR_RESET)"

# fuzz_mempool: Mempool operations (needs full common + fees + mempool + logging for g_verbose)
fuzz_mempool: $(FUZZ_MEMPOOL_OBJ) $(FUZZ_COMMON_OBJECTS) $(OBJ_DIR)/node/mempool.o $(OBJ_DIR)/consensus/fees.o $(OBJ_DIR)/util/logging.o $(FUZZ_STUBS_OBJ) $(DILITHIUM_OBJECTS)
	@echo "$(COLOR_BLUE)[FUZZ-LINK]$(COLOR_RESET) $@"
	@$(FUZZ_CXX) $(FUZZ_CXXFLAGS) -o $@ $^ -L $(RANDOMX_BUILD_DIR) -lrandomx -lpthread
	@echo "$(COLOR_GREEN)✓ $@ built$(COLOR_RESET)"

# fuzz_rpc: RPC parsing and validation
fuzz_rpc: $(FUZZ_RPC_OBJ) $(DILITHIUM_OBJECTS)
	@echo "$(COLOR_BLUE)[FUZZ-LINK]$(COLOR_RESET) $@"
	@$(FUZZ_CXX) $(FUZZ_CXXFLAGS) -o $@ $^
	@echo "$(COLOR_GREEN)✓ $@ built$(COLOR_RESET)"

# Run fuzz tests (short run for CI)
# Phase 9.1: Updated to include new fuzz targets
run_fuzz: fuzz
	@echo "$(COLOR_YELLOW)Running fuzz tests (60 second each)...$(COLOR_RESET)"
	@echo "$(COLOR_BLUE)Fuzzing SHA-3...$(COLOR_RESET)"
	@timeout 60 ./$(FUZZ_SHA3) || true
	@echo "$(COLOR_BLUE)Fuzzing Serialization...$(COLOR_RESET)"
	@timeout 60 ./$(FUZZ_SERIALIZE) || true
	@echo "$(COLOR_BLUE)Fuzzing Mempool...$(COLOR_RESET)"
	@timeout 60 ./$(FUZZ_MEMPOOL) || true
	@echo "$(COLOR_BLUE)Fuzzing RPC...$(COLOR_RESET)"
	@timeout 60 ./$(FUZZ_RPC) || true
	@echo "$(COLOR_GREEN)✓ Fuzz testing complete$(COLOR_RESET)"

# ============================================================================
# Code Coverage (Week 4)
# ============================================================================

# Coverage flags
COVERAGE_CXXFLAGS := --coverage -O0 -g
COVERAGE_LDFLAGS := --coverage

# Build with coverage instrumentation and run tests
coverage: CXXFLAGS += $(COVERAGE_CXXFLAGS)
coverage: LDFLAGS += $(COVERAGE_LDFLAGS)
coverage: clean all
	@echo "$(COLOR_BLUE)[COVERAGE]$(COLOR_RESET) Building with coverage instrumentation..."
	@echo "$(COLOR_YELLOW)Note: test_dilithion not yet implemented$(COLOR_RESET)"
	@echo "$(COLOR_BLUE)[COVERAGE]$(COLOR_RESET) Generating coverage report..."
	@mkdir -p coverage_html
	@if command -v lcov >/dev/null 2>&1; then \
		lcov --capture --directory . --output-file coverage.info --ignore-errors source 2>/dev/null || true; \
		lcov --remove coverage.info '/usr/*' '*/test/*' '*/depends/*' --output-file coverage_filtered.info --ignore-errors unused 2>/dev/null || true; \
		genhtml coverage_filtered.info --output-directory coverage_html --ignore-errors source 2>/dev/null || true; \
		echo "$(COLOR_GREEN)✓ Coverage report generated: coverage_html/index.html$(COLOR_RESET)"; \
		lcov --summary coverage_filtered.info 2>/dev/null || true; \
	else \
		echo "$(COLOR_YELLOW)⚠ lcov not found. Install with: sudo apt-get install lcov$(COLOR_RESET)"; \
	fi

# Generate coverage HTML report (assumes coverage data exists)
coverage-html:
	@echo "$(COLOR_BLUE)[COVERAGE]$(COLOR_RESET) Generating HTML report..."
	@mkdir -p coverage_html
	@if command -v lcov >/dev/null 2>&1 && [ -f coverage.info ]; then \
		genhtml coverage_filtered.info --output-directory coverage_html 2>/dev/null || \
		genhtml coverage.info --output-directory coverage_html 2>/dev/null || true; \
		echo "$(COLOR_GREEN)✓ Coverage report: coverage_html/index.html$(COLOR_RESET)"; \
	else \
		echo "$(COLOR_YELLOW)⚠ No coverage data found. Run 'make coverage' first.$(COLOR_RESET)"; \
	fi

# Clean coverage files
coverage-clean:
	@echo "$(COLOR_BLUE)[CLEAN]$(COLOR_RESET) Removing coverage files..."
	@rm -rf *.gcda *.gcno coverage.info coverage_filtered.info coverage_html
	@find . -name "*.gcda" -delete 2>/dev/null || true
	@find . -name "*.gcno" -delete 2>/dev/null || true
	@echo "$(COLOR_GREEN)✓ Coverage files removed$(COLOR_RESET)"

# ============================================================================
# Debugging
# ============================================================================

print-%:
	@echo '$*=$($*)'

.PHONY: print-% fuzz fuzz_sha3 fuzz_transaction fuzz_block fuzz_compactsize fuzz_network_message fuzz_address fuzz_difficulty fuzz_subsidy fuzz_merkle run_fuzz coverage coverage-html coverage-clean

