# Mutation record: headers activation work, fetch base and the review folds (fix/v460-headers)

Mutation run 18:41 to 19:34 CADT on 7 Nov 2026 (fold 3), head 3025612c. The source arms were re-run in full on that head because fold 3 changed comments in `src/net/headers_manager.{h,cpp}` and `src/node/ibd_coordinator.cpp` and added test A-28b; the two commits after it (318944d8, 145a469e) change only `scripts/check_no_fortest_calls.sh` (no `src/` file). Run on the Windows PC (MSYS2), not on dil-miner-2.

Each arm: the mutation applied as an exact one-occurrence text replacement (scratchpad fold2/mut.py) to the tree at the head above, test_dilithion rebuilt, the five suites run (HM = headers_manager_activation_work_tests, BF = headers_manager_backfill_tests, FB = ibd_fetch_base_tests, IC = ibd_coordinator_tests, IF = ibd_functional_tests, one process each), the file restored from a byte copy taken before the mutation, and the restore verified by sha256 byte compare (the hash in the last column is the pre-mutation hash; the post-restore hash matched in every arm, and `git diff` of the file was empty). The control row (clean build): after the run the worktree was cleaned (`make clean`) and `test_dilithion` rebuilt from the restored source at head 145a469e, and the five suites were run as one process each: HM=0 BF=0 FB=0 IC=0 IF=0 (12, 5, 23, 7 and 18 test cases, all passed; `fork_detection_tests` 18, `fork_cancel_work_gate_tests` 104 and `peer_download_clock_tests` 59 also rc 0). The base row printed by the run itself (FB=201) executed the previous run's last mutant binary (m31 pre-run) and is not a baseline, so it is not cited.

| arm | mutation | suite rc | RED tests | restore sha256 match |
|---|---|---|---|---|
| m1 | F1 ignores indexChainWork (new entry takes the map-parent work) | HM=201 BF=0 FB=0 IC=200 IF=0 | a1_reorg_tip_with_absent_parent, a2b_chainwork_is_monotone, a3_best_header_never_below_the_tip, a6_replay_of_the_observed_shape, test_header_height_not_below_chain_after_tip_callback | yes (e4e822a8a4c9) |
| m2 | F2 removed (existing-entry correction block disabled) | HM=201 BF=0 FB=0 IC=0 IF=0 | a15_case1_height_and_work_corrected_and_moved, a15_case2_work_only, a15_case3_height_only, a15_case4_best_header_refresh, a2_existing_entry_corrected_from_index | yes (e4e822a8a4c9) |
| m3 | F1 height from pprev instead of the index height | HM=201 BF=0 FB=0 IC=200 IF=0 | a1_reorg_tip_with_absent_parent, a3_best_header_never_below_the_tip, a6_replay_of_the_observed_shape, test_header_height_not_below_chain_after_tip_callback | yes (e4e822a8a4c9) |
| m4 | F3 unconditional overwrite of chainwork from the index | HM=200 BF=0 FB=0 IC=0 IF=0 | a2b_chainwork_is_monotone | yes (e4e822a8a4c9) |
| m5 | UpdateBestHeader call after F2 removed | HM=201 BF=0 FB=0 IC=0 IF=0 | a2_existing_entry_corrected_from_index | yes (e4e822a8a4c9) |
| m6 | FetchBaseHeight returns chain_height unconditionally (F4 removed) | HM=0 BF=0 FB=201 IC=0 IF=0 | a10_cap_at_max_reorg_depth, a11_stale_entries_cleared_once, a11_three_deep, a12_fork_bias_interplay, a13_block_peer_is_not_the_headers_peer, a14_two_races_same_base, a16_in_transit_above_the_tip_is_not_requested_twice, a17_stale_live_entry_for_the_loser, a18_candidate_hash_in_flight_kept_by_the_clear, a20_clear_runs_when_the_peer_window_is_full, a24_best_header_changes_at_an_unchanged_base, a25_tip_grows_on_the_losing_branch_at_an_unchanged_base, a28_a_no_range_tick_resets_the_key_so_the_same_range_clears_again, a28b_an_early_return_tick_resets_the_key_so_the_same_range_clears_again, a8_both_siblings_in_the_map, a8_direct_request_names_the_sibling, a8_tick_inside_grace | yes (76d748e72251) |
| m7 | tip compare is membership of the tip hash in GetHeadersAtHeight instead of the best-chain hash | HM=0 BF=0 FB=201 IC=0 IF=0 | a8_both_siblings_in_the_map | yes (76d748e72251) |
| m8 | cap removed (walk to genesis) | HM=0 BF=0 FB=201 IC=0 IF=0 | a10_cap_at_max_reorg_depth | yes (76d748e72251) |
| m9 | effective_lower_bound left at chain_height (F5 half-applied) | HM=0 BF=0 FB=201 IC=0 IF=0 | a10_cap_at_max_reorg_depth, a11_stale_entries_cleared_once, a11_three_deep, a13_block_peer_is_not_the_headers_peer, a14_two_races_same_base, a16_in_transit_above_the_tip_is_not_requested_twice, a17_stale_live_entry_for_the_loser, a20_clear_runs_when_the_peer_window_is_full, a24_best_header_changes_at_an_unchanged_base, a25_tip_grows_on_the_losing_branch_at_an_unchanged_base, a28_a_no_range_tick_resets_the_key_so_the_same_range_clears_again, a28b_an_early_return_tick_resets_the_key_so_the_same_range_clears_again, a8_both_siblings_in_the_map, a8_direct_request_names_the_sibling, a8_tick_inside_grace | yes (76d748e72251) |
| m10a | F6 removed | HM=0 BF=0 FB=201 IC=0 IF=0 | a11_stale_entries_cleared_once, a11_three_deep, a14_two_races_same_base, a16_in_transit_above_the_tip_is_not_requested_twice, a17_stale_live_entry_for_the_loser, a18_candidate_hash_in_flight_kept_by_the_clear, a20_clear_runs_when_the_peer_window_is_full, a24_best_header_changes_at_an_unchanged_base, a25_tip_grows_on_the_losing_branch_at_an_unchanged_base, a28_a_no_range_tick_resets_the_key_so_the_same_range_clears_again, a28b_an_early_return_tick_resets_the_key_so_the_same_range_clears_again | yes (76d748e72251) |
| m10b | F6 unconditional (runs every call) | HM=0 BF=0 FB=201 IC=0 IF=0 | a11_stale_entries_cleared_once, a17_stale_live_entry_for_the_loser | yes (76d748e72251) |
| m11 | m_last_fetch_base updated only while the base is below the tip | HM=0 BF=0 FB=200 IC=0 IF=0 | a14_two_races_same_base | yes (76d748e72251) |
| m12a | F2 corrects the chainwork but not the height | HM=201 BF=0 FB=0 IC=0 IF=0 | a15_case1_height_and_work_corrected_and_moved, a15_case3_height_only, a15_case4_best_header_refresh, a2_existing_entry_corrected_from_index | yes (e4e822a8a4c9) |
| m12b | F2 writes the height with a bare assignment (index membership stays) | HM=201 BF=0 FB=0 IC=0 IF=0 | a15_case1_height_and_work_corrected_and_moved, a15_case3_height_only, a15_case4_best_header_refresh | yes (e4e822a8a4c9) |
| m13 | the clear reaches above the tip (range extended to the best header) | HM=0 BF=0 FB=201 IC=0 IF=0 | a11_stale_entries_cleared_once, a11_three_deep, a17_stale_live_entry_for_the_loser | yes (76d748e72251) |
| m14 | hash comparison removed in DropStaleInRange (null guard kept) | HM=0 BF=0 FB=201 IC=0 IF=0 | a11_three_deep, a17_stale_live_entry_for_the_loser, a18_candidate_hash_in_flight_kept_by_the_clear | yes (522dfeff7f40) |
| m15 | best-header refresh removed from SetEntryHeight (AM-4) | HM=201 BF=0 FB=0 IC=0 IF=0 | a15_case4_best_header_refresh | yes (e4e822a8a4c9) |
| m16 | ProcessHeaders writer bypasses SetEntryHeight (bare height =) | HM=201 BF=0 FB=0 IC=0 IF=0 | a15_case5_writer_site_moves_membership | yes (e4e822a8a4c9) |
| m17 | P-1: the clear classifies against the best-header hash instead of FetchHashAtHeight | HM=0 BF=0 FB=200 IC=0 IF=0 | a18_candidate_hash_in_flight_kept_by_the_clear | yes (76d748e72251) |
| m18 | P-2: the null keep-hash guard removed from the live-entry comparison | HM=0 BF=0 FB=201 IC=0 IF=0 | a19_null_keep_hash_clears_marks_and_leaves_live_entries | yes (522dfeff7f40) |
| m19 | P-3: the peer-capacity return placed before the base and the clear | HM=0 BF=0 FB=201 IC=0 IF=0 | a20_clear_runs_when_the_peer_window_is_full | yes (76d748e72251) |
| m21 | item 8: the back-fill loop removed (never runs) | HM=0 BF=201 FB=0 IC=0 IF=0 | a21_body_only_reorg_intermediate_block_is_backfilled, a22_null_index_work_ancestor_takes_the_derived_work | yes (e4e822a8a4c9) |
| m22 | F-2: the back-fill null-chainwork guard removed | HM=0 BF=201 FB=0 IC=0 IF=0 | a22_null_index_work_ancestor_takes_the_derived_work, a22c_null_work_ancestor_with_no_map_parent_stops_the_backfill | yes (e4e822a8a4c9) |
| m23 | F-6: SetEntryHeight skips the best-chain cache invalidation (cached best height still updated) | HM=201 BF=0 FB=0 IC=0 IF=0 | a15_case4_best_header_refresh | yes (e4e822a8a4c9) |
| m24 | F-10: the clear key reverts to the base only | HM=0 BF=0 FB=201 IC=0 IF=0 | a24_best_header_changes_at_an_unchanged_base, a25_tip_grows_on_the_losing_branch_at_an_unchanged_base, a28_a_no_range_tick_resets_the_key_so_the_same_range_clears_again | yes (76d748e72251) |
| m25 | F-11: the orphan-parent force-request reads the header chain directly | HM=0 BF=0 FB=201 IC=0 IF=0 | a26_orphan_parent_force_request_asks_for_the_candidate_hash | yes (76d748e72251) |
| m26 | F-11: the failed-range recovery reads the header chain directly | HM=0 BF=0 FB=200 IC=0 IF=0 | a27_failed_range_recovery_looks_up_the_candidate_hash | yes (76d748e72251) |
| m27 | F-9: the back-fill continues past a refused ancestor (inserts nearer ones) | HM=0 BF=201 FB=0 IC=0 IF=0 | a23_bad_nbits_ancestor_stops_the_backfill_dilv, a23_bad_nbits_ancestor_stops_the_backfill_regtest | yes (e4e822a8a4c9) |
| m28 | F-10 / F-15: no key reset when there is no range (stale chain height / keep survive) | HM=0 BF=0 FB=201 IC=0 IF=0 | a28_a_no_range_tick_resets_the_key_so_the_same_range_clears_again | yes (76d748e72251) |
| m29 | F-16: the back-fill takes the height from the block index instead of the map parent when the index work is null | HM=0 BF=201 FB=0 IC=0 IF=0 | a22_null_index_work_ancestor_takes_the_derived_work | yes (e4e822a8a4c9) |
| m30 | F-13: the back-fill derives height and work without a map parent (the pre-fold-2 shape) instead of stopping | HM=0 BF=201 FB=0 IC=0 IF=0 | a22c_null_work_ancestor_with_no_map_parent_stops_the_backfill | yes (e4e822a8a4c9) |
| m31 | T-1: the three early-return resets of the remembered clear key (`m_last_fetch_base`, `m_last_fetch_chain_height`, `m_last_fetch_keep`) removed from the headers-not-above-the-tip return | HM=0 BF=0 FB=201 IC=0 IF=0 | a14_two_races_same_base, a28b_an_early_return_tick_resets_the_key_so_the_same_range_clears_again | yes (76d748e72251) |
| m20 | item 6: the lock removed from ForkCandidate::GetExpectedHashAtHeight (WSL, TSan build; scripts/run_fork_candidate_expected_hash_tsan.sh --expect-race) | TSan: exit 66, 1 data race naming the accessor | fork_candidate_expected_hash_tsan_tests race arm | yes (9fb3bd986ada) |

Kills: 32 of 32 source arms RED on the fold-3 head (m1 to m31 with m10 and m12 split into a/b; m20 is the TSan arm), plus m20 (the TSan arm, last run in fold 2; production `src/` changed in comments only since, so it is not re-run). There is no surviving mutant.

m28, which the previous record called an equivalent mutant, is NOT equivalent and is killed by A-28. The earlier argument was that a tick with no range sets `m_last_fetch_base` to fetch_base == chain_height, which cannot equal the base of a later ranged tick (base < chain_height). That is wrong: after a disconnect to the base height B, a no-range tick at chain height B sets the remembered base to B, and the next ranged tick (the tip back on the losing branch at C) has base B again. The remembered chain height C and keep vector K then match too, unless the no-range tick reset them, so the clear would be skipped. A-28 drives exactly that sequence (ranged tick, tip disconnected to the base, no-range tick, tip back with a stale entry, ranged tick with the same base, chain height and keep) and sees the second clear (SpyCalls 1 != 2, the stale entry stays, the winning block is not requested).

Arms added in fold 2: m29 (F-16: the back-fill takes the height from the block index instead of the map parent when the index work is null; A-22 now gives the map a height shift so the two differ) killed by A-22; m30 (F-13: the back-fill derives the height and work without a map parent instead of stopping) killed by A-22c; m28 re-attributed to A-28 (F-15). All other arms were re-run on the fold-2 head.

Arm added in fold 3: m31 (T-1) removes the three resets in the early return of `IBDCoordinator::FetchBlocks` taken when the best header is not above the tip (`m_last_fetch_base = -1`, `m_last_fetch_chain_height = -1`, `m_last_fetch_keep.clear()`). It is killed by A-28b (`a28b_an_early_return_tick_resets_the_key_so_the_same_range_clears_again`), and also by A-14. A-28b is driven through `FetchBlocks` via `r.Fetch()`, like A-28: a ranged call, then a call where the headers are not above the tip (the early return), then a ranged call with the same base, chain height and keep must clear again (SpyCalls 1 != 2 under the mutant). It is not driven through `Tick`, because `Tick` returns earlier in production (at the header-lag check before `FetchBlocks`), so this reset is near-unreachable there; the reset is a defensive invariant and A-28b pins it at the `FetchBlocks` level.

A mutant that removes only one (or two) of the three resets is equivalent by construction, so the arm removes all three. The clear runs when `fetch_base != m_last_fetch_base || chain_height != m_last_fetch_chain_height || best != m_last_fetch_keep`. Each reset alone makes its own term true at the next ranged tick: a reset base of -1 never equals a real `fetch_base` (>= 0), a reset chain height of -1 never equals a real chain height, and a cleared keep never equals the keep of a ranged tick (that vector has `chain_height - fetch_base` >= 1 entries). So any single surviving reset forces the clear and the observable behaviour is unchanged; only removing all three leaves the whole old key in place and lets the same range skip the clear. That is why m31 is the three-line removal.

## F-14: the guard's own self-test is its mutant check

`scripts/check_no_fortest_calls.sh` was mutated in a scratch copy (scratchpad fold3/scan_mut.py), one line per arm, and its `--self-test` run on each copy. A mutant is killed when the self-test fails (rc 1). The unmutated script passes `--self-test` and the live scan (rc 0, in the gate run on the final head, RESULT.md). Fold 3 re-cut the arms for the final script (22 arms, s1 to s22, replacing the old s1 to s11); all 22 are killed. The second column of each line names the self-test arm that fired.

```
s1 rc=1 line comments are not stripped | SELF-TEST FAIL: the allowlisted wrapper plus a comment / string copy of its text was flagged (a comment must n
s2 rc=1 string contents are not blanked | SELF-TEST FAIL: the allowlisted wrapper plus a comment / string copy of its text was flagged (a comment must n
s3 rc=1 the member-access rule never fires (heuristic decides) | SELF-TEST FAIL: shape 'member_after_cast' was reported only by the differential (the scanner missed it)
s4 rc=1 the differential never reports | SELF-TEST FAIL: a scanner that drops member calls was NOT caught by the differential: rc=0
s5 rc=1 the stale-entry check is disabled | SELF-TEST FAIL: an allowlist entry with a count above the actual calls was NOT reported stale: rc=0 
s6 rc=1 the allowlist count is not enforced from above | SELF-TEST FAIL: allowlist arm 'al_copy' was NOT flagged (false-ok)
s7 rc=1 a name with no type word is a declaration | SELF-TEST FAIL: shape 'bare' was NOT flagged (false-ok)
s8 rc=1 the binary-operator check is removed | SELF-TEST FAIL: shape 'bare_double_mul' was NOT flagged (false-ok)
s9 rc=1 a char that is not a type token is a boundary (last-resort else) | SELF-TEST FAIL: shape 'bare_after_assign_and' was NOT flagged (false-ok)
s10 rc=1 any quote after an identifier is a digit separator | SELF-TEST FAIL: shape 'wchar_prefix' was NOT flagged (false-ok)
s11 rc=1 an unclosed quote drops its newline | SELF-TEST FAIL: the line number after an unclosed quote is wrong: rc=1 src/net/x.cpp:2: obj.ResetForTest(
s12 rc=1 raw prefix judged on the last character only | SELF-TEST FAIL: shape 'ident_ending_u8R' was NOT flagged (false-ok)
s13 rc=1 the ForTests suffix is not covered | SELF-TEST FAIL: shape 'suffix_tests_bare' was NOT flagged (false-ok)
s14 rc=1 template arguments are not accepted | SELF-TEST FAIL: shape 'member_template' was reported only by the differential (the scanner missed it)
s15 rc=1 block comments are not stripped | SELF-TEST FAIL: the allowlisted wrapper plus a comment / string copy of its text was flagged (a comment must n
s16 rc=1 return is not a keyword | SELF-TEST FAIL: shape 'after_return' was NOT flagged (false-ok)
s17 rc=1 access specifiers are not a boundary | SELF-TEST FAIL: the clean fixture was flagged:
s18 rc=1 template<...> is not a boundary | SELF-TEST FAIL: the clean fixture was flagged:
s19 rc=1 a preprocessor line is not a boundary | SELF-TEST FAIL: the clean fixture was flagged:
s20 rc=1 a pointer mark is not a type token | SELF-TEST FAIL: the clean fixture was flagged:
s21 rc=1 any word( ... ) group is skipped as an attribute | SELF-TEST FAIL: shape 'bare_after_type_and_macro_call' was NOT flagged (false-ok)
s22 rc=1 a comparison > is read as template arguments | SELF-TEST FAIL: shape 'bare_after_comparison' was NOT flagged (false-ok)
```

The arms: s1 line comments not stripped; s2 string contents not blanked; s3 the member-access rule never fires (the declaration heuristic decides), killed only by the arm that rejects a call reported by the differential alone; s4 the differential never reports; s5 the stale-entry (allowlist count above the calls) check disabled; s6 the allowlist count not enforced from above; s7 a name with no type word taken as a declaration; s8 the binary-operator check removed; s9 a non-type char taken as a boundary; s10 any quote after an identifier taken as a digit separator; s11 an unclosed quote drops its newline; s12 the raw-string prefix judged on the last character only; s13 the `ForTests` suffix not covered; s14 template arguments not accepted; s15 block comments not stripped; s16 `return` not a keyword; s17 access specifiers not a boundary; s18 `template<...>` not a boundary; s19 a preprocessor line not a boundary; s20 a pointer mark not a type token; s21 any `word( ... )` group skipped as an attribute; s22 a comparison `>` read as template arguments.

m20 (item 6) re-run on the fold-2 head, WSL Linux TSan build, through heavy.sh, together with the P2P-14 arm:

```
4724d54d216eff7f49f35ed584f61d26bac9ad1a
build1 rc=0 tsan_dyn_syms=137
SELF-TEST clean='0 0' named='1 1' other='1 0'
SELF-TEST OK
p2p14 rc=0
================ ARM: inverted-control ================
EXIT=124
VERDICT: HUNG - a real deadlock, not merely an observed inversion
INVERSION_REPORTS=2  DATA_RACE_REPORTS=0
CONTROL FIRED: a single lock-order-inversion report names cs_main (CChainState) and cs_headers (CHeadersManager)
================ SUMMARY ================
arm                EXIT  inversions  data-races  reach
registered            0           0           0  A=200 B=200
unregistered          0           0           0  A=200 B=0
accessor-unsafe      66           0           1  reads=17740 writes=4000
accessor-safe         0           0           0  reads=17603 writes=4000
invalidate-if         0           0           0  A=200 B=200 C_committed=200
inverted-control    124           2           0  A=0 B=0 X=0
RESULT: PASS - clean arms clean, evidence arm exited 0, control fired
shipped rc=0
TSAN_SYMS_DYNAMIC=137  LIBTSAN_LINKED=0
CANARY tsan_reported=3/3 plain_exit0=10/10
EXIT=0  DATA_RACE_REPORTS=0  REPORTS_NAMING_GetExpectedHashAtHeight_LINES=0
[fork-candidate-tsan] REACH writes=20000 reads=40000 bad=0
RESULT: PASS - canary fired, race arm clean with full reach counters
build2(mutant) rc=0
mutant rc=0
TSAN_SYMS_DYNAMIC=137  LIBTSAN_LINKED=0
CANARY tsan_reported=3/3 plain_exit0=10/10
EXIT=66  DATA_RACE_REPORTS=1  REPORTS_NAMING_GetExpectedHashAtHeight_LINES=1
[fork-candidate-tsan] REACH writes=20000 reads=40000 bad=2
RESULT: MUTANT KILLED - TSan reported a data race naming GetExpectedHashAtHeight
DONE
```

After the last arm the objects and binaries in the tree were the last mutant's: the tree was rebuilt from the restored source and the suites re-run before any binary was cited (see RESULT.md for the final-head gate build).
