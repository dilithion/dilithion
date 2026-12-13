#!/usr/bin/env bash
# ============================================================================
# run_test_suites.sh — execute the standalone (non-Boost) test binaries.
#
# WHY THIS EXISTS
# ---------------
# Until this script landed, `make tests` had a one-line recipe:
#     @echo "✓ All tests built successfully"
# It BUILT ~44 test binaries and executed NONE of them. CI (.github/workflows/
# ci.yml) never invoked `make tests` at all — it built and ran only
# test_dilithion (the Boost suite) and wallet_load_guard_test. Net effect: the
# entire standalone-test corpus had never been executed by any automated
# process. Several suites had bit-rotted to the point of not compiling.
#
# This script is the single source of truth for:
#   * WHICH standalone suites exist,
#   * WHICH tier each runs in (fast = PR-gating, full = scheduled),
#   * WHICH are QUARANTINED and the written reason why,
#   * the per-suite timeout.
#
# The Makefile derives its build lists from `--list <tier>` so the roster
# cannot drift from what gets built.
#
# RULES FOR EDITING THE ROSTER
#   * Never make a suite green by weakening its assertions. Quarantine it with
#     a reason instead — a quarantine is loud and auditable, a loosened
#     assertion is silent.
#   * A quarantine entry MUST carry a reason string. Empty reason = live.
#   * NO APOSTROPHES IN A REASON. ROSTER is a single-quoted shell string, so a
#     lone ' closes it and the script dies with a syntax error. Write "the X
#     abort", not "X's abort". A syntax error here makes `--list` print
#     nothing, which the Makefile turns into a hard error rather than an
#     empty (vacuously green) build list.
#   * NO PIPES IN A REASON either, now that a fifth field exists: `read` puts
#     the remainder in the LAST variable, so a stray | silently truncates the
#     reason and turns its tail into ARGS. validate_roster() rejects it.
#   * Removing a quarantine requires the suite to actually pass.
#
# USAGE
#   scripts/run_test_suites.sh [--list|--list-boost] [--fail-fast] [--check-roster]
#                              [fast|full|all]
#     --list          print the standalone suite names in the tier (build-list generation)
#     --list-boost    print the boost: suite names in the tier (tag-build test gate)
#     --fail-fast     stop at the first failing suite (default: run all, then
#                     report the full roster and exit non-zero)
#     --check-roster  validate the roster, print the live/partial/quarantined
#                     census, and exit. Runs nothing.
# ============================================================================

set -u

# ---------------------------------------------------------------------------
# ROSTER: tier|suite|timeout_seconds|reason|args
#
# tier:    fast = runs on every PR;  full = scheduled/nightly + on demand
#
# ONE INVARIANT governs the reason field, and every rule below is a consequence
# of it: A NON-EMPTY REASON MEANS SOMETHING IN THIS ROW IS NOT RUN.
#
#   reason EMPTY               -> LIVE. The whole suite runs. ARGS must be
#                                 empty; there is nothing to say about scope.
#   reason "partial: <text>"   -> LIVE WITH ARGS. The suite RUNS, but only the
#                                 part ARGS selects; <text> says what is
#                                 excluded and why. ARGS must be NON-EMPTY.
#                                 A partial row is NOT excused from failing.
#   reason anything else       -> QUARANTINED. Nothing runs. It is still BUILT
#                                 (so it cannot rot further) and the reason is
#                                 printed. ARGS must be empty.
#
# WHY `partial:` EXISTS. Every suite in this roster is a hand-written main()
# calling scenario functions in sequence -- censused 2026-09-07, 51 rows, zero
# Boost -- and 24 of them assert(). assert() aborts the PROCESS, so on a failing
# suite only the FIRST failure is ever observed and every later scenario in the
# file has never executed at all. Two consequences, both bad:
#   * every quarantine reason of the form "N assertions fail" is a systematic
#     UNDERCOUNT -- N is the number seen before the abort, not the number that
#     fail;
#   * quarantine is all-or-nothing, so one broken scenario removes the whole
#     file from the gate, including the scenarios that were passing. That is
#     coverage lost to a bookkeeping limitation, not to a defect.
# `partial:` is the narrower instrument: exclude the broken scenario in writing,
# keep the rest gating. The suites cooperate via src/test/test_only_selector.h,
# which gives a hand-written main a `--only=<name>` selector that exits non-zero
# on an unknown name (so a typo in ARGS fails loudly instead of silently running
# nothing).
#
# ARGS is word-split into separate argv entries. It is not a shell: no quoting,
# no globbing, no substitution.
# ---------------------------------------------------------------------------
# A suite name prefixed boost: is NOT a standalone binary. It names a Boost
# test suite that lives INSIDE the aggregate test_dilithion binary and is run
# as a per-suite invocation:
#     ./test_dilithion --run_test=<suite>
# WHY PER-SUITE: the whole-aggregate run (./test_dilithion with no filter)
# hangs on Windows/MSYS2, so the consensus-critical security suites are
# rostered here as first-class rows and executed one suite per process. Each
# row gets its own PASS/FAIL/TIMEOUT line and log. boost: rows are EXCLUDED
# from --list (they are not make targets); the Makefile tests-* targets depend
# on test_dilithion directly so the binary is always built before the run.
# A quarantine reason prefixed NOBUILD: additionally excludes the suite from
# --list, i.e. it is not even compiled. Use ONLY for suites whose source no
# longer compiles against current APIs — everything else stays in the build so
# further rot is caught immediately.
#
# Every entry below was measured by executing the binary (Windows/MSYS2,
# 2026-08-08, commit 0129850b). Status of every suite is recorded in the F4 PR
# body. NOTHING here was made green by weakening an assertion.
#
# RE-MEASURED 2026-08-10 after merging main (Windows/MSYS2): fast tier 32/32
# pass in 72s wall, full tier's live suites pass. dfmp_mik_tests came off
# quarantine because #156 landed and it now passes. wallet_load_guard_tests was
# added -- it was in main's old hand-maintained `tests:` list and the derived
# build list would otherwise have silently stopped building it. The gate was
# confirmed discriminating by injecting a deliberately-failing suite: the runner
# exited 1 and `make tests-fast` exited 2; both returned to 0 on its removal.
#
# ADDED 2026-09-05 (Windows/MSYS2, measured by executing both binaries):
# vdf_consensus_test (25/25 pass, 0.9s) and vdf_lottery_test (11/11 pass). Both
# were ORPHANED -- built by the Makefile, named by no roster row, no aggregate
# make target and no workflow, so `make tests` had never run either. The whole
# DilV VDF test surface was unrun. Registration proved live by a discriminating
# check, not by absence of error: `make -n tests-build` mentioned neither suite
# before their sources were touched and both after. COUNTED, not derived: the
# fast tier is now 41 rows, 37 of them live (4 quarantined). The "32/32 in 72s"
# figure above is the 2026-08-10 measurement and is no longer the current count.
#
# PARTIAL 2026-09-07: chain_case_2_5_equivalence_tests, the first row to use it,
# and it immediately found what the mechanism was built to find. Measured on
# Linux (WSL Ubuntu-24.04, the platform every runs-on: in ci.yml uses), each
# scenario run ALONE via --only=:
#     scenario_1  exit 0        scenario_2  exit 134 (assert, :305)
#     scenario_3  exit 0        scenario_4  exit 134 (assert, :392)
#     scenario_5  exit 0
# SCENARIO 4 HAD NEVER BEEN OBSERVED FAILING. Its assert is unreachable behind
# scenario_2, which aborts the process first, so 3, 4 and 5 had never executed
# in any run of this suite -- and the quarantine reason named scenario_2 alone,
# because that is genuinely all anyone could see. The two failures share one
# cause: both assert ok=true after a ConnectTip failure that follows a committed
# disconnect, and ActivateBestChainStep now truncates and triggers auto_rebuild.
# Selection 1+3+5 passes 5/5 deterministically and now GATES, where previously
# the whole file was quarantined and nothing in it ran at all.
#
# UNQUARANTINED 2026-09-11: connman_tests. ITS QUARANTINE REASON WAS INVERTED,
# and that is the part worth recording. It read "SUSPECTED REAL: high-load
# throughput test loses messages ... Message loss under load in CConnman is not
# a stale expectation." Measured (Windows/MSYS2): the suite fails 12 of 12 runs,
# deterministically, popping exactly 1000 of 10000 pushed -- not a flake, so
# there was never a rate to measure. CNode::PushProcessMsg caps the queue at
# MAX_PROCESS_QUEUE_SIZE and pops the OLDEST when full ("BUG #275: Cap process
# queue to prevent OOM from fast senders"). The "message loss" the test detected
# IS that defence working; the STALE thing was the assertion, which predates the
# cap and asserted an unbounded lossless queue.
#
# So the reason had it exactly backwards, and a maintainer following it would
# have gone looking for a loss bug in CConnman and removed an OOM defence. The
# scenario now pins the defence instead of denying it (a cap exists and bites,
# the survivors are the NEWEST and contiguous, the queue empties, throughput
# measured over a batch that fits), and a second scenario pins the send queue's
# OPPOSITE policy -- PushSendMsg drops the NEWEST and keeps the oldest. Neither
# policy was tested by anything before this change.
#
# SUPERSEDED BY NETH-2 (v4.6.0, register P2P-4): both BUG #275 count caps described above are
# gone. The process queue and the send queue are bounded in BYTES (fPauseRecv / fPauseSend, ported
# from Bitcoin Core) and drop nothing; connman_tests now pins that (lossless, in order, pause set
# past the bound and cleared on drain).
#
# The lesson, since this is the second quarantine reason found pointing the
# wrong way: a quarantine reason is an UNVERIFIED HYPOTHESIS until someone runs
# the thing and reads the code it accuses. "SUSPECTED REAL" is a claim about
# production code and deserves the same evidence bar as any other.
#
# QUARANTINE LIFTED 2026-09-07: rpc_tests. Measured on Linux (WSL Ubuntu-24.04,
# which is the platform every `runs-on:` in ci.yml uses), N=20 with the
# exit-code histogram, using scripts/measure_suite_stability.sh:
#     BEFORE  PASS=0  FAIL=20  HANG=0   histogram: 1 x20
#     AFTER   PASS=20 FAIL=0   HANG=0   histogram: 0 x20
# A DETERMINISTIC failure, not a hang -- which is why the quarantine was lifted
# rather than its timeout raised. The stated reason was accurate but incomplete:
# it named the auth/permissions init, and fixing that revealed two further real
# requirements the never-starting server had hidden (the X-Dilithion-RPC CSRF
# header, then HTTP Basic credentials). The quarantine was covering three
# defects, not one.
#
# integration_tests was NOT quarantined and needs its own note, because its exit
# code cannot show what changed: it exited 0 BEFORE and 0 AFTER. It had been
# passing while its RPC server never started once -- Start() failed, the test
# printed "may be port conflict or system limitation" and returned true. Proven
# by MUTATION rather than by exit code: with the permissions init removed the
# suite now exits 1 (mutant dies), so the fix is load-bearing.
#
# Negative controls were added at the same time and are the reason the lift is
# worth anything: before them, deleting the CSRF check in server.cpp left every
# suite in this roster green. Verified load-bearing by disabling that gate --
# rpc_tests exits 1 -- and restored.
#
# TIER: rpc_tests is fast, NOT full, and that is load-bearing rather than a
# preference. It is the only suite that pins the CSRF and auth gates by asserting
# they REJECT. In the full tier those pins run nightly and on roster-touching PRs
# only -- so a PR that deleted the CSRF block in server.cpp would merge GREEN,
# which is the exact hole the negative controls were written to close. A gate that
# does not run on the PR that breaks it is not a gate. Cost is ~6s.
#
# QUARANTINE LIFTED 2026-09-07: miner_tests and wallet_tests. Same root cause as
# rpc_tests -- the HARNESS never performed setup that production performs, the
# code correctly refused, and the SUITE was quarantined for it. Measured on
# Linux (WSL Ubuntu-24.04 = the platform every runs-on in ci.yml uses), N=20
# with exit-code histograms via scripts/measure_suite_stability.sh:
#     miner_tests    BEFORE PASS=0 FAIL=20 (1x20)   AFTER PASS=20 FAIL=0 (0x20)
#     wallet_tests   BEFORE PASS=0 FAIL=20 (1x20)   AFTER PASS=20 FAIL=0 (0x20)
# Deterministic failures, not hangs -- which is why the quarantines were lifted
# rather than their timeouts raised.
#
# miner_tests had TWO harness defects and the controller was right about both:
#   (a) randomx_init_for_hashing was never called (0 calls here, 1 in
#       integration_tests.cpp, which passes the identical assertions);
#   (b) CreateEasyTarget() built an all-0xFF target, which MINE-008
#       (miner/controller.cpp:170-181) explicitly rejects as unachievable, so
#       StartMining returned false. The old reason said "the mining controller
#       does not start under the test harness" -- it starts fine; the harness
#       was handing it an input the product had learned to refuse.
# wallet_tests: no chainparams init (its own error said so), plus a fee
# expectation of 1000 ions against MIN_RELAY_FEE=10000 (amount.h:26 -- NOT
# MIN_RELAY_TX_FEE in consensus/fees.h, which has the same value and does not
# gate this path; cite the one that fires).
#
# TIER: both are fast, not full, for the reason rpc_tests is. A suite that only
# runs nightly does not gate the PR that breaks it. Measured cost: miner_tests
# 19s (it mines for real), wallet_tests under 1s.
#
# ORPHAN REGISTRATION 2026-09-08/09. Twenty-seven Makefile test targets were
# named by no roster row -- built by nothing, run by nothing, invoked by no
# workflow.
#
# THE COUNT MOVED THREE TIMES AND THAT IS THE REAL FINDING. An audit said 24,
# my census said 18, a second reader found 9 more. Nobody was careless: each
# method drew a different boundary (one compared against `--list all`, which
# drops NOBUILD rows and so MANUFACTURES orphans; one matched only targets
# linking $(OBJ_DIR)/test/, missing the ones under digital_dna/, vdf/ and
# miner/). A fourth hand count would have produced a fourth number, so the
# census is now a MACHINE CHECK -- scripts/check_roster_completeness.sh, wired
# into the roster self-tests, fails on any unrostered test target. The roster
# cannot silently drift again and nobody has to be careful.
#
# NAME TRAP worth one line: wallet_load_guard_test (script-driven, run by CI)
# and wallet_load_guard_tests (compiled suite, rostered) are DIFFERENT tests
# one character apart. Seeing the plural in the roster and ticking off the
# singular is a mistake that has already cost a reviewer a step.
# Every verdict below was MEASURED by executing the binary once on Linux/WSL
# (the platform every runs-on: in ci.yml uses) against binaries newer than HEAD
# (staleness checked: 16 built, 0 stale), with hangs classified by CPU TIME
# rather than by silence:
#
#   14 PASS   -> registered live (12 fast, 1 full, 1 was already the selftest)
#    1 FAIL   -> hd_wallet_standalone_tests, diagnosed, fixed in PR #187
#    1 NOBUILD-> difficulty_determinism_test does not link
#    1 vacuous-> batch_verifier_race_tests "passes without TSan and proves nothing"
#                -- ⛔ WRONG, and lifted 2026-09-13; see the note below.
#    1 hang   -> batch_verifier_race_control, BY DESIGN, see below
#
# QUARANTINE LIFTED 2026-09-13: batch_verifier_race_tests. ITS REASON WAS INVERTED
# (the third this week, after connman_tests and chain_case_2_5). The row said the
# race "is only observable under -fsanitize=thread, so a plain PASS would report
# coverage it does not have". Measured at origin/main 911e6e9c (Linux/WSL, g++ 13.3):
#   pre-fix control, TSAN=1 build : 0 TSan reports; hangs (killed at 180s)
#   pre-fix control, plain build  : hangs (killed at 60s)
#   fixed suite, plain            : 3/3 PASS, ~1s     fixed suite, TSAN=1: 10/10 PASS, 0 reports
# TSan is silent because the pre-fix shared batch state is std::atomic plus a
# mutex-guarded string: a LOGIC race (cross-batch contamination, size_t underflow,
# Wait() never wakes), with no unsynchronised access for TSan to report. The
# harness's own oracle and hang ARE the detector, so a plain PASS is real coverage.
# The TSan-instrumentation positive control (a 5-line racy program) did report
# (rc 66), so the silence is the race's class, not a broken sanitizer.
# Anti-vacuity is enforced in ci.yml (build-and-test, gcc/Release): the pre-fix
# control must NOT pass, or the step fails.
#
# TWO TARGETS ARE DELIBERATELY NOT ROSTERED, and both would be wrong to add:
#
#   batch_verifier_race_control -- the Makefile's `batch_verifier_race_control:` recipe says it
#     "deterministically HANGS -- proving the harness is a real discriminator".
#     Its hang is the point. Rostering it would file a working control as a
#     defect, and the verdict would look genuine. It also served as the positive
#     control for the census instrument: 0.03s CPU over 114s wall is
#     unambiguously blocked, which is what licenses calling
#     wallet_encryption_at_rest_tests (71.5s CPU over 75s wall) real work.
#     It IS run -- by a ci.yml step that requires it to hang or fail, never pass.
#
#   genesis_gen -- a TOOL that generates a genesis block, not a gated test.
#
# The corrected denominator is 18, not the 23 first reported: comparing Makefile
# targets against `--list all` manufactures orphans, because --list deliberately
# drops NOBUILD rows. net_tests came out "orphaned" that way while carrying a
# roster row with a written reason. Compare against the ROSTER, not the derived
# build list.
# Rows carried from int/v4.6.0-r8 in the 2026-09-13 reconciliation. The boost:
# rows are a MECHANISM main has no equivalent of (Boost suites inside
# test_dilithion, run per-suite, single-sourced to the tag workflow via
# --list-boost); dropping them would silently remove the tag-time security gate.
# They were carried with a trailing empty ARGS field to match this roster's
# 5-field format -- r8's rows predate that field.
# QUARANTINE LIFTED 2026-09-17: mining_integration_tests. Its reason (b) -- that
# block_validation_coinbase asserting REJECT for a 100 DIL coinbase at height 0
# and getting ACCEPT was "a possible missing consensus check" -- is FALSIFIED.
# CheckCoinbase (src/consensus/validation.cpp) EXEMPTS height 0 by design since
# 827b1c0f (v4.0.0, 2026-03-28: "Genesis block: pre-funded addresses can exceed
# normal subsidy", :254-257) and enforces coinbase <= subsidy + fees at every
# height >= 1 (:282-285). 827b1c0f did not touch the test, which had been
# correct at height 0 when written (c677b051, 2025-10-27): the roster author saw
# a real failure and attributed it to the wrong cause. Reason (a) -- expects 1
# coinbase output, gets 3 -- is the DFMP 3-output rule (:304-307). Both were
# STALE TESTS, not gaps. Genesis is hash-pinned and the only block without a
# pprev, so no other block reaches CheckCoinbase at height 0.
# Measured at origin/main 940d3a95, Windows/MSYS2 g++ 15.2.0, binary newer
# than HEAD, 0.08s wall:
#   before: 5/7 -- coinbase_transaction_creation FAIL (expected 1 output, got 3);
#           block_validation_coinbase FAIL (over-subsidy at height 0 accepted)
#   after : 7/7 PASS -- value arms re-pointed to height 1 under the mainnet
#           3-output layout; a NEW height-0 ACCEPT arm pins the exemption
#   kill 1: delete the value cap (:282-285) -> block_validation_coinbase RED at
#           "Coinbase one satoshi over subsidy at height 1 should be rejected"
#   kill 2: delete the genesis exemption (:255-257) -> RED at "Over-subsidy
#           coinbase at height 0 must be ACCEPTED (genesis exemption)"
#   validation.cpp sha256-restored after each kill; clean rebuild 7/7.
# TIER: unchanged (full, 900s). It runs in under 1s, so a fast-tier promotion is
# open -- a separate, deliberate row change, not folded into the lift.
# ADDED 2026-09-19 (register row LOCAL-FAST-TIER-COVERS-8-OF-88-BOOST-SUITES,
# index suites): boost:tx_index_tests, boost:tx_index_integration_tests,
# boost:coinstatsindex_tests, boost:coinstatsindex_integration_tests. Before
# this, the fast tier rostered 8 of the 88 Boost suites and none of the index
# suites, so a local `make tests-fast` said nothing about -txindex or
# -coinstatsindex. Names are the literal BOOST_AUTO_TEST_SUITE( arguments.
# Measured alone, one process per suite, Windows/MSYS2 at 16b8b807: 13.5s /
# 31.7s / 11.6s / 4.4s wall (61s total), all "No errors detected"; 300s each is
# ~9x headroom over the slowest. tx_index_tests runs 72 of its 73 cases here:
# atomicity_via_filesystem_failure is POSIX-only by design.
# CONSEQUENCE BEYOND THE LOCAL TIER: a live fast boost: row is also emitted by
# --list-boost fast, so these four now gate TAG builds too (build-{linux,macos,
# windows}.yml and the dilv twins), including macOS, where no workflow ran
# test_dilithion's index suites before.
# ADDED 2026-09-24 (v4.6.0 RPC-surface lane, D5): boost:rpc_envelope_tests (the
# JSON-RPC envelope / result-echo / audit-log suite added by the envelope lane,
# which no roster row ran), plus this lane's boost:rpc_websocket_tests (the
# WebSocket transport's auth, permission, rate-limit, Origin and frame-size
# arms) and boost:base58_tests (embedded-NUL decoding). Measured together in
# one process, Windows/MSYS2 at 4adc087f: 11.3s / 12.7s / 0.02s wall, "No
# errors detected". The WebSocket suite's two handshake-bound arms, added after
# that measurement, include one deliberate 10 s wait (the handshake receive
# timeout). 300s / 300s / 120s leaves 10x+ headroom. As fast boost: rows they
# also gate tag builds through --list-boost fast.
# ADDED 2026-10-12 (v4.6.0 NETH-1, P2P-5): boost:p2p_size_cap_tests (payload size
# caps at header parse, driven through the real wire path into the production
# ExtractMessages loop: a block at the derived cap (MAX_BLOCK_SIZE + 144 +
# the widest cmpctblock framing) buffered, one byte more refused at header parse
# with, at the first examination of a newly arrived header, at most 24 + one recv
# chunk buffered (pinned to the receive loop's one-chunk-per-extract cadence), every size row
# checked against the largest honest message its production serializer emits,
# unknown commands at the global cap). Measured in one process,
# Windows/MSYS2: well under 1 s wall; 300s leaves 100x+ headroom.
# ADDED 2026-10-31 (v4.6.0 TXRELAY): boost:tx_relay_bounds_tests (tx-relay request marks
# expire at 60 s, the per-peer cap of 5000 marks, the bounded rejects and known-inventory maps; frozen
# clock, the real inv handler, the production sweep and disconnect entry points). 300s row.
# ADDED 2026-09-26 (v4.6.0 lane-D fold, D10): boost:rpc_client_ip_tests (the
# caller-address arms of MIKATTEST-CLIENT-IP-NOT-SET-ON-BATCH-OR-WS: a seed-
# configured server with a fake ASN database, single / batch / WebSocket).
# Measured Windows/MSYS2 on the fold: 6.7 s wall; 120 s is 17x headroom. The
# same fold's WebSocket arms (handshake deadline 10 s, frame deadline 30 s,
# a trickle, Stop() during a handshake) took rpc_websocket_tests to 91.0 s;
# its 300 s row keeps 3x headroom.
#
# QUARANTINES LIFTED 2026-10-08 (lane Q, v4.6.0; each passed 10/10 on MSYS2 AND
# WSL/Linux, binary newer than the commit, release candidate 46d92231 + this lane):
#   phase1_test              stale MIN_TX_FEE/FEE_PER_BYTE hard-code replaced by
#                            formula-independent properties reading the live constant,
#                            with mutant controls inside the test; a flat base
#                            (MIN_TX_FEE=50000) in fees.h makes it abort (measured rc=3).
#   dna_history_test         STALE CONTRACT, not a bug: update_identity returns
#                            DNA_CHANGED when core_dimensions_changed() (IPS moves >10%,
#                            digital_dna.h:379); the test expected UPDATED. Contract provenance:
#                            DNA_CHANGED + core_dimensions_changed() + the 0.9/1.1 IPS ratio
#                            were introduced together in e5ed5acb (2026-03-15, Phase 5 Sybil
#                            Defense); git history and header agree. Now asserts DNA_CHANGED
#                            (+ archive entry added), plus a sub-10% control that must return
#                            UPDATED (which ALSO archives the superseded DNA; only the return code differs
#                            from DNA_CHANGED) and the new IPS stored.
#   difficulty_determinism_test  the "does not LINK" reason was only partly true: the
#                            missing symbols were not just GetDataDir but DFMP::g_identityDb,
#                            g_verbose, ... -- a link line that is a hand-picked object list.
#                            Linking $(CORE_OBJECTS) + $(CHIAVDF_OBJECTS) like every
#                            sibling target fixes it (Makefile: that target's prerequisite
#                            list, not a one-liner in effect). Verified: CORE_OBJECTS
#                            are the PRODUCTION objects (test seams are separate
#                            *_fdsettest.o) and NDEBUG appears nowhere in the Makefile, so
#                            this does not link a test-flavoured or assert-stripped core.
#   tx_relay_tests           the Windows-only teardown hang did NOT reproduce: 10/10 clean
#                            exits on MSYS2 (and 10/10 on WSL) at this commit.
#                            The 2026-08-15 hang was NEVER ROOT-CAUSED; it
#                            was lifted on 10/10 non-reproduction only. If it recurs, the
#                            earlier diagnosis (Windows winsock/thread-join teardown, clean
#                            under Linux TSan) is the starting point, not a fix.
#   test_passphrase_validator  (policy decision) complexity is ADVISORY per
#                            commit ac09642a (2026-04-03: "Lower minimum from 16 to 8
#                            characters (complexity now advisory) ... Common passwords still
#                            rejected as a hard requirement"). The two stale cases
#                            (abcdefghijkl, ABCDEFGHIJKL) now expect ACCEPT and assert the
#                            advisory tip naming the missing classes; controls prove the tip
#                            assertion can fail; common-password rejection still asserted.
# LIFTED 2026-10-08: seed_attestation_key_tests. Stale
#   call: :865 Save(dir) predates mandatory seed-key encryption (seed_attestation.cpp:497
#   refuses a plaintext Save without allowPlaintext). Now an explicit allowPlaintext=true
#   round-trip, plus a control that a no-passphrase, no-opt-in Save() is REFUSED.
# LIFTED 2026-10-08 (v4.6.0 hygiene fold): net_tests. Mechanical port: a local CPeerManager
#   replaces the removed g_peer_manager global (062af9d2), CreateVersionMessage takes the two
#   addresses, and main() installs chain params + a light RandomX VM (GetGenesisHash needs
#   both). Compiles and passes against the 42f945c7 base plus the hygiene changes.
#   Not built by any CI workflow; adding a CI job is a .github/ follow-up.
# ADDED 2026-10-08 (hygiene fold): boost:net_hygiene_tests (VERSION nonce + g_network_stats
#   concurrency checks). Sub-second; 120 s is ample headroom.
# ADDED 2026-11-18 (miner-page gate branch): boost:rpc_miner_page_tests (13 s measured),
#   boost:rpc_token_page_gate_tests (1 s), boost:rpc_limiter_unknown_method_tests (15 s),
#   boost:rpc_limiter_shed_tests (17 s: it parks a handler for 6 s in three cases). Limits
#   are 120 s for the sub-15 s suites and 300 s for the two that bind 127.0.0.2 and wait
#   on a parked handler, which leaves 8x or more headroom for a sanitizer or a loaded host.
#   The 127.0.0.2 cases warn and skip where the host cannot bind that address.
# ADDED 2026-11-21 (v4.6.0 wallet/node A1): boost:rpc_amount_tests (the exact amount parser and
#   the sendtoaddress / estimatesendfee wire rows; a funded in-memory wallet, no wallet file).
# Kept quarantined: four_node_test (NOBUILD, accurate; full tier).
ROSTER='
fast|boost:rpc_envelope_tests|300||
fast|boost:rpc_amount_tests|300||
fast|boost:wallet_largesend_tests|600||
fast|boost:rpc_websocket_tests|300||
fast|boost:rpc_client_ip_tests|120||
fast|boost:rpc_miner_page_tests|300||
fast|boost:rpc_token_page_gate_tests|120||
fast|boost:rpc_limiter_unknown_method_tests|300||
fast|boost:rpc_limiter_shed_tests|300||
fast|boost:base58_tests|120||
fast|boost:dna_push_cadence_tests|120||
fast|boost:test_log_knob_tests|120||
fast|boost:net_hygiene_tests|120||
fast|boost:connect_checks_tests|600||
fast|boost:coinbase_maturity_activation_tests|600||
fast|boost:connect_gate_wiring_tests|600||
fast|boost:chain_migration_tests|900||
fast|boost:reject_notice_tests|300||
fast|boost:logging_size_tests|300||
fast|boost:vdf_connect_tests|600||
fast|boost:vdf_window_rules_tests|600||
fast|boost:vdf_window_reorg_repair_tests|600||
fast|boost:MalleabilityTests|300||
fast|boost:reorg_depth_cap_tests|300||
fast|boost:process_new_block_fixture_tests|600||
fast|boost:p2p_size_cap_tests|300||
fast|boost:tx_relay_bounds_tests|300||
fast|boost:getheaders_reply_tests|600||
fast|boost:activation_gate_tests|600||
fast|boost:reserved_range_policy_tests|600||
fast|boost:chainparams_regtest_selfconsistent_tests|300||
fast|boost:headers_manager_activation_work_tests|300||
fast|boost:headers_manager_backfill_tests|300||
fast|boost:ibd_fetch_base_tests|300||
fast|boost:hostloop_tests|300||
fast|boost:block_release_hash_match_tests|600||
fast|boost:fork_cancel_work_gate_tests|600||
fast|boost:tx_index_tests|300||
fast|boost:tx_index_integration_tests|300||
fast|boost:rest_api_tests|300||
fast|boost:coinstatsindex_tests|300||
fast|boost:coinstatsindex_integration_tests|300||
fast|boost:shutdown_order_tests|300||
fast|boost:inflight_timeout_tests|300||
fast|boost:peer_download_clock_tests|300||
fast|boost:d5_wire_tests|300||
fast|boost:send_buffer_backpressure_tests|300||
fast|boost:d5_evidence_tests|300||
fast|boost:p2p_gate_tests|300||
fast|header_nbits_canonical_tests|180||
fast|legacy_validateheader_pow_tests|180||
fast|peer_eviction_gate_tests|120||
fast|peer_map_orphan_tests|120||
fast|reorg_wal_abort_startup_tests|120||
fast|rpc_auth_tests|120||
fast|rpc_host_header_tests|60||
fast|http_server_wallet_gate_tests|60||
fast|ratelimiter_tests|180||
fast|crypter_tests|300||
fast|script_tests|180||
fast|addrman_v2_tests|180||
fast|peer_scorer_tests|180||
fast|peer_scorer_banman_integration_tests|180||
fast|header_proof_checker_tests|180||
fast|nbits_work_saturation_tests|120||
fast|vdf_checker_nbits_equality_tests|120||
fast|proof_checker_selection_tests|120||
fast|chain_selector_tests|180||
fast|http_socket_timeout_tests|60||
fast|deferred_reclamation_tests|180||
fast|leaf_index_invariant_tests|180||
fast|queue_parent_pin_publication_tests|180||
fast|regtest_cap_rejection_tests|180||
fast|getchaintips_equivalence_tests|180||
fast|chain_work_smoke_tests|180||
fast|competing_sibling_below_checkpoint_tests|180||
fast|headers_manager_to_chain_selector_wiring_tests|180||
fast|fast_path_2_boundary_tests|180||
fast|v4_1_checkpoint_enforcement_tests|180||
fast|v4_1_chain_selector_suppression_tests|180||
fast|auto_rebuild_marker_mode_symmetry_tests|180||
fast|add_block_index_flag_merge_tests|180||
fast|port_chain_selector_invariants_tests|180||
fast|legacy_vs_port_differential_tests|180||
fast|magnet_canonical_health_tests|180||
fast|bug_003_block_size_tests|180||
fast|dfmp_heat_overflow_tests|300||
fast|mik_registration_persistence_tests|300||
fast|dna_propagation_tests|300||
fast|chainstate_integrity_tests|300||
fast|reorg_wal_crash_injection_tests|300||
fast|wallet_persistence_tests|300||
fast|wallet_load_guard_tests|120||
fast|wallet_encryption_integration_tests|600||
fast|genesis_all_networks_tests|600||
fast|shutdown_disarm_ownership_tests|60||
fast|test_only_selector_selftest|60||
fast|phase1_test|120||
fast|timestamp_tests|120||
fast|seed_attestation_key_tests|180||
fast|test_passphrase_validator|60||
fast|chain_case_2_5_equivalence_tests|180||
fast|headerssync_gate_arming_tests|120||
fast|headerssync_accumulator_seeding_tests|120||
fast|headerssync_work_bound_tests|120||
fast|headerssync_termination_tests|120||
fast|minimum_chain_work_kat_tests|120||
fast|vdf_consensus_test|300||
fast|vdf_lottery_test|300||
fast|rpc_tests|300||
fast|miner_tests|900||
fast|wallet_tests|300||
fast|test_authenticated_encryption|60||
fast|test_iv_reuse_detection|60||
fast|test_secure_allocator|60||
fast|dfmp_v34_test|60||
fast|fork_staging_legacy_path_tests|60||
fast|ipv6_smoke_tests|60||
fast|legacy_block_arrival_chainsel_gate_tests|120||
fast|phase_9_telemetry_rpc_tests|120||
fast|port_fork_staging_tests|60||
fast|registration_manager_tests|120||
fast|regtest_chainparams_smoke|60||
fast|v4_2_time_decay_cooldown_tests|60||
fast|hd_wallet_standalone_tests|120||
fast|difficulty_determinism_test|60||
fast|dna_p2p_test|120||
fast|verification_test|120||
fast|vdf_test|120||
fast|vdf_miner_test|120||
fast|asert_test|60||
fast|eda_test|60||
fast|dna_history_test|120||
full|integration_tests|600||
full|connman_tests|600||
full|tx_relay_tests|600||
full|mining_integration_tests|900||
full|dfmp_mik_tests|600||
full|net_tests|600||
full|randomx_mode_test|1800||
full|large_pages_optin_test|2100||
full|wallet_encryption_at_rest_tests|300||
fast|batch_verifier_race_tests|60||
full|four_node_test|900|NOBUILD: this target is not a binary at all -- it is a PHONY whose recipe RUNS scripts/four_node_local.sh, standing up a live 4-node regtest mesh (smoke 10 180). That matters mechanically, not just descriptively: a quarantined row is still BUILT so it cannot rot, and "building" this one EXECUTES the mesh. Rostering it without NOBUILD made the CI build step run a 4-node harness and fail (Makefile:1154, Error 2, full-tier leg) -- caught by CI on the first push, which is the system working. NOBUILD keeps it COUNTED in the register while excluding it from --list, so nothing builds or runs it. Run it deliberately: make four_node_test.|
'

# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
LIST_ONLY=0
LIST_BOOST=0
FAIL_FAST=0
CHECK_ONLY=0
TIER="all"
for arg in "$@"; do
    case "$arg" in
            --list)         LIST_ONLY=1 ;;
            --list-boost)   LIST_BOOST=1 ;;
            --fail-fast)    FAIL_FAST=1 ;;
            --check-roster) CHECK_ONLY=1 ;;
        fast|full|all) TIER="$arg" ;;
        *) echo "run_test_suites.sh: unknown argument '$arg'" >&2; exit 2 ;;
    esac
done

# ---------------------------------------------------------------------------
# validate_roster — runs BEFORE anything else, including --list.
#
# --list is what the Makefile derives its build lists from, so a malformed
# roster must BREAK THE BUILD rather than quietly produce a shorter list. A
# build list that silently lost a suite is the failure mode this whole file
# exists to prevent; a roster error that only surfaced at run time would
# reintroduce it one layer down.
#
# It validates the WHOLE roster, not just the selected tier: a broken `full`
# row is still broken when someone runs `fast`, and finding it only on the
# nightly is finding it late.
# ---------------------------------------------------------------------------
validate_roster() {
    local errs=0 line tier suite timeout reason args nfields
    while IFS= read -r line; do
        [ -z "$line" ] && continue
        # Field count first: `read a b c d e` puts the remainder in e, so a
        # stray pipe inside a reason truncates the reason and turns its tail
        # into ARGS -- invisible in every output the row then produces.
        nfields=$(( $(printf '%s' "$line" | tr -cd '|' | wc -c) + 1 ))
        if [ "$nfields" -ne 5 ]; then
            echo "ROSTER ERROR: $(printf '%s' "$line" | cut -d'|' -f2) has $nfields fields, expected 5 (tier|suite|timeout|reason|args). A pipe inside a reason does this." >&2
            errs=$((errs + 1))
            continue
        fi
        IFS='|' read -r tier suite timeout reason args <<EOF
$line
EOF
        # Trim ARGS. `fast|x|60||` with a trailing SPACE parses to args=" ",
        # which is non-empty, so a live row would be rejected for carrying ARGS
        # it does not have -- and a partial: row would be accepted as having a
        # selection it does not have. dilithion-7b flagged the shape while
        # adding the field to two rows. Whitespace must not decide either
        # answer.
        case "$args" in
            *[![:space:]]*)
                args="${args#"${args%%[![:space:]]*}"}"
                args="${args%"${args##*[![:space:]]}"}"
                ;;
            *) args="" ;;
        esac
        case "$tier" in
            fast|full) ;;
            *) echo "ROSTER ERROR: $suite has unknown tier '$tier' (expected fast or full)" >&2; errs=$((errs + 1)) ;;
        esac
        case "$timeout" in
            ''|*[!0-9]*) echo "ROSTER ERROR: $suite has a non-numeric timeout '$timeout'" >&2; errs=$((errs + 1)) ;;
        esac
        case "$reason" in
            partial:*)
                # A partial: row with no ARGS excludes nothing while its reason
                # claims it does -- a gate reporting on a scope nobody declared.
                if [ -z "$args" ]; then
                    echo "ROSTER ERROR: $suite is marked partial: but carries no ARGS, so it excludes nothing while its reason says it does. Give it the --only= selectors, or drop the partial: prefix." >&2
                    errs=$((errs + 1))
                # ARGS PRESENCE IS NOT ARGS CONTENT. The first version of this
                # validator checked only that ARGS was non-empty, and
                # `--list-scenarios` sailed through it: the binary prints its
                # scenario names, runs NOTHING, and exits 0, so the row reported
                # [PASS] on zero executed scenarios. That is precisely the green
                # -covering-nothing outcome this whole feature exists to
                # prevent, arriving through the feature itself.
                #
                # So a partial: row must carry at least one real selection, and
                # must not carry a query flag that suppresses execution.
                elif printf '%s' "$args" | grep -qw -- '--list-scenarios'; then
                    echo "ROSTER ERROR: $suite has --list-scenarios in its ARGS. That flag makes the binary print its scenario names, run NOTHING and exit 0, so the row would report PASS having executed nothing." >&2
                    errs=$((errs + 1))
                elif ! printf '%s' "$args" | grep -qE '(^|[[:space:]])--only=[^[:space:]]+'; then
                    echo "ROSTER ERROR: $suite is marked partial: but its ARGS name no scenario (expected at least one --only=<name>). ARGS: $args" >&2
                    errs=$((errs + 1))
                fi
                ;;
            *)
                # ARGS on a live row runs something other than what the roster
                # says. ARGS on a quarantined row is inert today and becomes a
                # lie the day the quarantine lifts.
                if [ -n "$args" ]; then
                    if [ -z "$reason" ]; then
                        echo "ROSTER ERROR: $suite is LIVE (empty reason) but carries ARGS '$args'. A row that runs only part of its suite must say so: prefix the reason with partial:." >&2
                    else
                        echo "ROSTER ERROR: $suite is QUARANTINED but carries ARGS '$args'. A quarantined row runs nothing, so the ARGS are inert -- and become wrong silently the day the quarantine lifts." >&2
                    fi
                    errs=$((errs + 1))
                fi
                ;;
        esac
    done <<EOF
$(printf '%s\n' "$ROSTER")
EOF
    if [ "$errs" -gt 0 ]; then
        echo "run_test_suites.sh: $errs roster error(s); refusing to continue." >&2
        return 1
    fi
    return 0
}

validate_roster || exit 2

rows() {
    printf '%s\n' "$ROSTER" | while IFS='|' read -r tier suite timeout reason args; do
        [ -z "${suite:-}" ] && continue
        if [ "$TIER" = "all" ] || [ "$TIER" = "$tier" ]; then
            printf '%s|%s|%s|%s|%s\n' "$tier" "$suite" "$timeout" "$reason" "$args"
        fi
    done
}

if [ "$CHECK_ONLY" -eq 1 ]; then
    # The census: the three states counted separately, because
    # "quarantined=N" alone cannot distinguish a suite that runs in part from
    # one that does not run at all.
    c_live=0; c_partial=0; c_quar=0
    while IFS='|' read -r tier suite timeout reason args; do
        [ -z "${suite:-}" ] && continue
        case "$reason" in
            '')        c_live=$((c_live + 1)) ;;
            partial:*) c_partial=$((c_partial + 1)) ;;
            *)         c_quar=$((c_quar + 1)) ;;
        esac
    done <<EOF
$(rows)
EOF
    echo "roster OK (tier: $TIER)  live=$c_live  partial=$c_partial  quarantined=$c_quar"
    exit 0
fi

if [ "$LIST_ONLY" -eq 1 ]; then
    # NOBUILD: entries are excluded from the build list. TWO reasons qualify,
    # and the second was learned the hard way on this branch:
    #   1. the source no longer compiles, so building it breaks everyone;
    #   2. "building" the target DOES something -- four_node_test is a PHONY
    #      whose recipe stands up a live 4-node mesh. A quarantined row is still
    #      BUILT so it cannot rot, so without NOBUILD the CI build step RAN the
    #      mesh and failed.
    # Either way the row stays in the register and is counted; it just does not
    # reach the build list. Their source does not compile, so adding
    # them to the build list would break the build for everyone. partial: rows
    # are INCLUDED: they run, so they must be built.
    rows | grep -v '|NOBUILD:' | cut -d'|' -f2 | grep -v '^boost:' | tr '\n' ' '
    echo
    exit 0
fi

if [ "$LIST_BOOST" -eq 1 ]; then
    # The boost: rows (Boost suites inside test_dilithion, run per-suite), as
    # bare suite names — consumed by the release/tag workflows so the set of
    # security suites gated at tag time is single-sourced from this roster.
    # Quarantined rows are excluded (they are not run here either).
    rows | awk -F'|' '$2 ~ /^boost:/ && $4 == "" { sub(/^boost:/, "", $2); print $2 }' | tr '\n' ' '
    echo
    exit 0
fi

# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------
LOGDIR="${TEST_SUITE_LOGDIR:-test-suite-logs}"
mkdir -p "$LOGDIR"

RESULTS=""
FAILED=0
QUARANTINED=0
PARTIAL=0
LIVE=0
DEGRADED=0
RAN=0
STALE=0
TOTAL_SEC=0

# Reference for the staleness guard below: the NEWEST source file, not HEAD's
# commit time.
#
# The first version of this compared the binary against HEAD's commit time. That
# is ONE-DIRECTIONAL and overclaimed: it catches "binary older than the commit",
# but happily passes a binary built two hours ago from a DIFFERENT tree onto an
# older-dated HEAD, and passes an UNCOMMITTED source edit entirely -- the case a
# developer hits most. It also inherited the committer clock: a forward-skewed
# timestamp on a push event marked every row STALE by 0h, and no rebuild could
# clear it, because rebuilding cannot move a commit's date.
#
# Source mtime is the real dependency. A binary older than a file it is built
# from is stale, whatever git thinks, and no clock but this filesystem's is
# involved.
HAVE_MAKE=0
command -v make >/dev/null 2>&1 && [ -f Makefile ] && HAVE_MAKE=1

SRC_REF=""
if [ -d src ]; then
    SRC_REF="$(find src Makefile -type f \( -name '*.cpp' -o -name '*.h' -o -name 'Makefile' \) \
                 -printf '%T@\n' 2>/dev/null | sort -rn | head -1)"
    SRC_REF="${SRC_REF%%.*}"
fi
case "${SRC_REF:-}" in (''|*[!0-9]*) SRC_REF=0 ;; esac
if [ "$SRC_REF" -le 0 ]; then
    # A guard with no reference is a guard that is off. Where that costs most,
    # refuse rather than shrug -- this is the silent-disable the guard exists to
    # prevent, turned on itself.
    if [ -n "${GITHUB_ACTIONS:-}${CI:-}" ] || [ -d src ]; then
        echo "========================================================================"
        echo "FATAL: the STALENESS GUARD could not determine a source reference time."
        echo "  src/ present=$([ -d src ] && echo yes || echo no)  CI=${GITHUB_ACTIONS:-}${CI:-}"
        echo "  Refusing to run: with no reference every PASS below would be"
        echo "  unverifiable, and an unverifiable PASS is exactly what this guard"
        echo "  exists to stop."
        echo "========================================================================"
        exit 2
    fi
    echo "  WARNING: no source tree found -- the STALENESS GUARD IS OFF for this"
    echo "           run. A PASS below does not prove the binaries match the source."
fi

echo "========================================================================"
echo "Standalone test suites — tier: $TIER"
echo "========================================================================"

while IFS='|' read -r tier suite timeout reason args; do
    [ -z "${suite:-}" ] && continue

    # A partial: row RUNS. It is the one non-empty reason that does not mean
    # "skipped" -- it means "this much of it runs, and here is what does not".
    case "${reason:-}" in
        '')        LIVE=$((LIVE + 1)) ;;
        partial:*) PARTIAL=$((PARTIAL + 1)) ;;
        *)
            printf '  [QUARANTINE] %-52s %s\n' "$suite" "$reason"
            RESULTS="${RESULTS}QUARANTINED|${suite}|0|${reason}\n"
            QUARANTINED=$((QUARANTINED + 1))
            continue
            ;;
    esac

    # ARGS is word-split deliberately: passed as one quoted string a suite sees
    # a single unparseable argv[1], exits non-zero on an unknown selector, and
    # the roster bug reads as a suite failure.
    # Same whitespace normalisation the validator applies, so the run loop and
    # the validator can never disagree about whether a row has ARGS.
    case "${args:-}" in
        *[![:space:]]*)
            args="${args#"${args%%[![:space:]]*}"}"
            args="${args%"${args##*[![:space:]]}"}"
            ;;
        *) args="" ;;
    esac

    args_arr=()
    if [ -n "${args:-}" ]; then
        read -r -a args_arr <<EOF
$args
EOF
    fi
    args_note=""
    [ -n "${args:-}" ] && args_note="  args: $args"

    bin=""
    boost_suite=""
    # The staleness oracle below greps the Makefile for "^<target>:" and only
    # then runs `make -q <target>`. A boost: row is NOT a make target --
    # deliberately so -- but the aggregate it actually runs IS one. Without this,
    # those rows never consult make's dependency graph and fall through to a
    # tree-wide mtime compare: a false STALE when any unrelated source is
    # touched, and a stale aggregate accepted when a dependency needs rebuilding
    # but no .cpp/.h mtime moved.
    make_target="$suite"
    case "$suite" in
        boost:*)
            # Boost suite inside test_dilithion -- run per-suite (see header).
            boost_suite="${suite#boost:}"
            make_target="test_dilithion"   # the binary these rows actually run
            for candidate in "./test_dilithion" "./test_dilithion.exe"; do
                [ -x "$candidate" ] && bin="$candidate" && break
            done
            ;;
        *)
            for candidate in "./$suite" "./$suite.exe"; do
                [ -x "$candidate" ] && bin="$candidate" && break
            done
            ;;
    esac
    if [ -z "$bin" ]; then
        printf '  [MISSING   ] %-52s binary not built\n' "$suite"
        RESULTS="${RESULTS}MISSING|${suite}|0|binary not built\n"
        FAILED=$((FAILED + 1))
        [ "$FAIL_FAST" -eq 1 ] && break
        continue
    fi

    # ---------------------------------------------------------------------
    # STALENESS GUARD. A PASS from a binary older than the code is worthless,
    # and -- this is the whole problem -- it is TEXTUALLY IDENTICAL to a real
    # one. Measured incident (2026-09-07, r8): 54 suites reported PASS on
    # binaries built two to four days before the merge under test. Nothing in
    # the output distinguished that run from a genuine one.
    #
    # It happens because `make` builds the node binaries and `make tests`
    # builds the roster: run the runner directly, or after a partial build,
    # and you test yesterday's code while reading today's green.
    #
    # A stale binary is NEVER a PASS. It is [STALE] and counted INCOMPLETE,
    # and it fails the run -- because "the gate did not actually execute" is
    # worse than a red, not better ([[lesson_absence_of_failure_is_not_evidence]]).
    # PRIMARY ORACLE: ask make. `make -q <binary>` exits 0 when the target is
    # up to date and non-zero when it needs remaking -- which is exactly the
    # question, answered by the real .d dependency graph.
    #
    # The tree-wide mtime comparison this replaces was too blunt: make relinks
    # PER dependency graph, so after editing one header an incremental
    # `make tests-fast` correctly leaves unrelated suites untouched -- and a
    # newest-source-in-the-tree reference then marks every one of them STALE.
    # Worse, the remedy the message printed could not clear it, because those
    # binaries did not need rebuilding in the first place.
    #
    # The mtime comparison is kept ONLY as a fallback for when make cannot
    # answer (no make on PATH, or a Makefile that cannot evaluate here). It uses
    # -le, not -lt: a binary with the SAME mtime as a source it depends on is
    # not demonstrably newer than it, and one-second filesystem granularity
    # makes that a real case rather than a pedantic one.
    #
    # OUT OF THE REFERENCE, deliberately: depends/ (Dilithium and chiavdf
    # objects link into every suite, so any touch there would mark the whole
    # roster stale), and .c/.cc/.hpp -- the suites are .cpp/.h. make -q knows
    # about all of them properly, which is the point of preferring it.
    #
    # A stale binary is NEVER a PASS. It is [STALE], counted INCOMPLETE, and it
    # fails the run -- "the gate did not actually execute" is worse than a red,
    # not better ([[lesson_absence_of_failure_is_not_evidence]]).
    stale_reason=""
    # Only trust make when it demonstrably HAS A RULE for this target. `make -q`
    # returns 0 for an existing file with no rule -- "up to date" because
    # nothing claims otherwise -- so a suite the Makefile does not name would be
    # silently passed by the oracle. Caught by this file's own sandbox, which
    # has no rule for its fake suite: the guard reported PASS on a deliberately
    # back-dated binary until this check was added.
    mq=99
    if [ "$HAVE_MAKE" -eq 1 ] && grep -q "^${make_target}:" Makefile 2>/dev/null; then
        make -q "$make_target" >/dev/null 2>&1; mq=$?
    fi
    # make -q: 0 = up to date, 1 = needs remaking, 2 = it could not answer
    # (no rule for this target, evaluation error). Only 1 means STALE. Treating
    # 2 as stale would mark every suite the Makefile does not name -- a wrong
    # answer dressed as a strict one -- so 2 falls through to the mtime check.
    if [ "$mq" -eq 1 ]; then
        stale_reason="make reports $make_target out of date against its own dependency graph"
    elif [ "$mq" -ne 0 ] && [ "$SRC_REF" -gt 0 ]; then
        bin_mtime="$(stat -c %Y "$bin" 2>/dev/null || stat -f %m "$bin" 2>/dev/null || echo 0)"
        if [ "$bin_mtime" -gt 0 ] && [ "$bin_mtime" -le "$SRC_REF" ]; then
            age=$(( (SRC_REF - bin_mtime) / 60 ))
            stale_reason="binary not newer than the newest source (by ${age}min); make could not answer, used mtime fallback"
        fi
    fi
    if [ -n "$stale_reason" ]; then
        printf '  [STALE     ] %-52s %s -- NOT RUN\n' "$suite" "$stale_reason"
        RESULTS="${RESULTS}STALE|${suite}|0|${stale_reason}\n"
        STALE=$((STALE + 1))
        FAILED=$((FAILED + 1))
        [ "$FAIL_FAST" -eq 1 ] && break
        continue
    fi

    log="$LOGDIR/${suite#boost:}.log"
    start=$(date +%s)
    if [ -n "$boost_suite" ]; then
        timeout --preserve-status -k 10 "$timeout" "$bin" \
            --run_test="$boost_suite" --report_level=short --log_level=error >"$log" 2>&1
    else
        timeout --preserve-status -k 10 "$timeout" "$bin" ${args_arr[@]+"${args_arr[@]}"} >"$log" 2>&1
    fi
    rc=$?
    end=$(date +%s)
    elapsed=$((end - start))
    TOTAL_SEC=$((TOTAL_SEC + elapsed))
    RAN=$((RAN + 1))

    note=""
    # randomx_mode_test is the large-page control. On a host with no hugetlb
    # pool it compares two hashes that both came from standard-page
    # allocations — i.e. a value against itself — and passes while covering
    # nothing. Detect that from the binary's own output and report it as
    # DEGRADED so it can never look like real coverage. The nightly
    # large-page job sets DILITHION_TEST_REQUIRE_LARGE_PAGES=1, which turns
    # the same condition into a hard failure inside the binary.
    if [ "$suite" = "randomx_mode_test" ] && [ "$rc" -eq 0 ]; then
        if grep -q 'Large pages actually engaged: NO' "$log" 2>/dev/null; then
            note="large pages did NOT engage — fallback path only, control is vacuous here"
            DEGRADED=$((DEGRADED + 1))
            printf '  [DEGRADED  ] %-52s %4ds  %s\n' "$suite" "$elapsed" "$note"
            RESULTS="${RESULTS}DEGRADED|${suite}|${elapsed}|${note}\n"
            continue
        fi
    fi

    # The reason travels into the SUMMARY for a partial row, so the written
    # statement of what is NOT covered is printed beside its green tick rather
    # than living only in the roster. A PASS whose scope was reduced and does
    # not say so is the same shape of defect as a stale binary reporting PASS.
    detail=""
    [ -n "${args:-}" ] && detail="$reason"

    if [ "$rc" -eq 0 ]; then
        printf '  [PASS      ] %-52s %4ds%s\n' "$suite" "$elapsed" "$args_note"
        RESULTS="${RESULTS}PASS|${suite}|${elapsed}|${detail}\n"
    # 143 is the one that actually happens here, and its absence meant EVERY
    # HANG WAS REPORTED AS A TEST FAILURE.
    #
    # `timeout --preserve-status` (line ~207) deliberately returns the command's
    # signal-derived status instead of timeout's own 124 — that is what the flag
    # is for. A SIGTERM'd child is 128+15 = 143, so the common timeout never
    # matched this branch and fell through to [FAIL] with "exit 143". Measured on
    # this machine rather than read from the man page:
    #
    #   timeout --preserve-status -k 10 1 sleep 30   -> 143   (SIGTERM honoured)
    #   timeout -k 10 1 sleep 30                     -> 124   (no --preserve-status)
    #   ... with SIGTERM trapped and ignored         -> 137   (SIGKILL after -k)
    #
    # Why it matters beyond the label: a hang and a genuine assertion failure have
    # completely different causes, and the RESULTS row drives the summary. Every
    # TIMEOUT row was being emitted as FAIL|...|exit 143, so a suite that hung
    # looked like a suite whose tests broke, and the TIMEOUT count was structurally
    # always zero.
    #
    # 124 is currently unreachable while --preserve-status is set; it is kept so
    # that removing that flag does not silently re-open the same hole in reverse.
    #
    # PLATFORM NOTE, corrected. An earlier revision of this comment attributed
    # exit 124 to Windows/MSYS2, citing the tx_relay_tests roster row ("exit 124
    # at 600s"). That attribution was never reproduced and is now contradicted:
    # measured under this runner's exact flags, native PING.EXE returns 143 on
    # both MSYS flavours, and 124 appears only WITHOUT --preserve-status -- a
    # flag that predates the roster note. So the roster row most likely records
    # a pre---preserve-status observation, not a platform difference. Both codes
    # stay matched because either can occur depending on the flag, but 124 is
    # NOT claimed to be "the Windows one".
    # The exit code alone does NOT identify a hang. 143 is SIGTERM and 137 is
    # SIGKILL from ANY source: a suite that raises SIGTERM on itself, or one the
    # OOM killer takes, produces the same code as one `timeout` killed -- and
    # would be filed as a hang that never happened. `elapsed` was already
    # measured and simply never consulted.
    #
    # THE TOLERANCE IS 2 SECONDS -- not 15, and not zero. Both extremes were
    # tried and both were wrong, so the reasoning is recorded here rather than
    # left to be re-derived:
    #
    #   15s (first attempt) was BACKWARDS in effect. Subtracting a large slack
    #   only widens the window in which a self-inflicted signal is mistaken for
    #   a hang: a self-TERM at 46s under a 60s limit would have been filed as
    #   TIMEOUT, which is the very confusion this check exists to remove.
    #
    #   0s is too tight to be safe. I observed a genuine hang under a 20s limit
    #   report elapsed=19s and get classified FAIL. A later 47-sample run did
    #   NOT reproduce that, so the mechanism is NOT the whole-second rounding I
    #   first claimed -- treat the 19s as unexplained scheduling jitter rather
    #   than a rounding law. Either way a threshold with zero margin turns any
    #   such jitter into a misfiled hang, and the cost of 2s of margin is
    #   nothing.
    #
    # 2s covers that sampling artefact and nothing else: it still rejects the
    # 46s-under-60 self-TERM by a 12-second margin. This matters most for the
    # crash-injection and shutdown suites, which kill themselves by design.
    elif { [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ] || [ "$rc" -eq 143 ]; } \
         && [ "$elapsed" -ge $(( timeout > 2 ? timeout - 2 : 0 )) ]; then
        printf '  [TIMEOUT   ] %-52s %4ds  (limit %ss, exit %s)\n' "$suite" "$elapsed" "$timeout" "$rc"
        RESULTS="${RESULTS}TIMEOUT|${suite}|${elapsed}|exceeded ${timeout}s (exit ${rc})\n"
        FAILED=$((FAILED + 1))
        echo "  ---- tail of $log ----"
        tail -n 30 "$log" | sed 's/^/  | /'
        [ "$FAIL_FAST" -eq 1 ] && break
    else
        printf '  [FAIL      ] %-52s %4ds  (exit %s)%s\n' "$suite" "$elapsed" "$rc" "$args_note"
        RESULTS="${RESULTS}FAIL|${suite}|${elapsed}|exit ${rc}\n"
        FAILED=$((FAILED + 1))
        echo "  ---- tail of $log ----"
        tail -n 40 "$log" | sed 's/^/  | /'
        [ "$FAIL_FAST" -eq 1 ] && break
    fi
done <<EOF
$(rows)
EOF

echo "========================================================================"
echo "SUMMARY (tier: $TIER)"
echo "------------------------------------------------------------------------"
printf '%b' "$RESULTS" | while IFS='|' read -r status suite secs detail; do
    [ -z "${suite:-}" ] && continue
    printf '  %-12s %-52s %4ss %s\n' "$status" "$suite" "$secs" "$detail"
done
echo "------------------------------------------------------------------------"
echo "  ran=$RAN  failed=$FAILED  quarantined=$QUARANTINED  degraded=$DEGRADED  stale=$STALE  wall=${TOTAL_SEC}s"
if [ "$STALE" -gt 0 ]; then
    echo "  ------------------------------------------------------------------"
    echo "  $STALE suite(s) were NOT RUN: their binaries are out of date."
    echo "  Those rows are INCOMPLETE, not passes. Rebuild the named suites"
    echo "  (make <suite>, or make tests-build for all of them) and re-run"
    echo "  before reading anything above as a result."
fi
# The roster census, separate from the run counts. `quarantined=N` alone
# cannot distinguish a suite that runs in PART from one that does not run at
# all, and conflating them is how partial coverage gets read as full coverage.
echo "  roster census: live=$LIVE  partial=$PARTIAL  quarantined=$QUARANTINED"
if [ "$PARTIAL" -gt 0 ]; then
    echo "  ($PARTIAL suite(s) ran a REDUCED scope — see the partial: reason beside each above)"
fi
echo "  per-suite output: $LOGDIR/<suite>.log"
echo "========================================================================"

if [ "$FAILED" -gt 0 ]; then
    echo "✗ $FAILED suite(s) failed."
    exit 1
fi
echo "✓ All non-quarantined suites in tier '$TIER' passed."
exit 0
