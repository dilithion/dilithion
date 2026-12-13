# Changelog

All notable changes to Dilithion are documented here.

Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project follows [Semantic Versioning](https://semver.org/).

- **Added** — new features
- **Changed** — changes to existing features
- **Deprecated** — features marked for removal
- **Removed** — removed features
- **Fixed** — bug fixes
- **Security** — security-related changes

For releases older than v4.0.0, see git tags and
[docs/CHANGELOG-LEGACY.md](docs/CHANGELOG-LEGACY.md).

---

## [Unreleased]

Tracked but not yet shipped. See `git log origin/main...HEAD` on a fresh checkout.

### Added
- **REST `/api/v1/utxos/{address}`: per-coin `"mature"` field.** Each coin now carries `"mature": true|false`. A block reward is `false` until the listing's view height reaches its creation height plus the maturity for that creation height; every other coin is always `true`. Wallets must not select a coin with `"mature": false`: the node refuses to relay or accept a spend of it. The browser wallet leaves such coins out of coin selection and the bridge deposit and says how many are still maturing. A client that does not read the field behaves as before. Additive: existing fields are unchanged.

- **REST `/api/v1/info`: `"network"` field.** The node's own network name (`mainnet`, `dilv`, `testnet`, `regtest`). `"chain"` is only `main` or `test`, so DIL and DilV both answer `main`; `"network"` is the one answer that tells the two coins apart. The browser wallet's light-mode bridge deposit reads it, so a seed server that does not report it (older than v4.6.0) refuses the deposit with "Nothing was sent". Additive: existing fields are unchanged.

### Fixed (browser light wallet and bridge deposit)
- **Light-mode fee limit, and what it does not cover**: before signing, the browser wallet refuses a payment whose fee (the coins in, less the payments out) is above the larger of 0.1 coin and four times the fee at the consensus minimum rate, and refuses a coin amount that is not a whole number of ions. This catches malformed amounts and an inflated fee rate. It does NOT catch a node that under-reports a coin: the change is worked out from the same figures, so the fee still looks ordinary. In light mode the browser wallet trusts the seed server for coin amounts until v4.6.1, which checks each coin amount against the transaction that created it. Use Full Node mode, or a node you run yourself, for large amounts until then.
- **Bridge deposit, Node RPC address**: `bridge.html` reads the Node RPC address once, when the deposit starts, and sends every call of that deposit to it. The address box, the chain toggle and the button are locked while the deposit runs. The node is asked its network again just before signing and just before broadcast, and the deposit stops with "Nothing was sent" if the answer differs.
- **Bridge deposit, signed transaction check**: in Full Node mode (the wallet page and `bridge.html`) the transaction the node signed is read before it is broadcast, and the deposit stops unless it spends exactly the coins that were selected (none added, none swapped, none missing) and pays exactly what was confirmed: the bridge address and amount, the bridge marker, and change back to one of the coins' own addresses. The node can neither add inputs nor change the outputs, so the transaction spends exactly the coins and pays exactly the outputs that were confirmed; the coin amounts still come from the node (see the amount caveat above).
- **Bridge deposit, light mode**: the deposit asks the API which network it serves (`"network"` on `/api/v1/info`) when it starts and again before broadcast, and stops if that is not the deposit's coin.
- **Coin selection**: a bad figure on a coin that could not be spent anyway (a block reward still maturing, or dust) no longer stops every payment; only a coin that could be spent is checked.
- **Wallet and bridge page text**: the Full Node send confirmation, the burn result, the recovery-phrase words and the mining counts are built from text nodes; no value from the node, the network or the wallet extension is parsed as HTML.
- **Bridge deposit chain**: the deposit is now refused, before any coin is listed or built, when its chain is not the wallet's active chain (a DilV wallet paying the DIL bridge address, or the reverse, was never credited). The deposit toggle now follows the active chain when the Bridge tab opens and when the wallet switches chain.
- **Change below the minimum output**: change smaller than 0.0005 (the node's minimum output) is no longer made into an output that the node refuses after signing; it goes to the fee, as in the node wallet. A payment below 0.0005 is refused before signing. The bridge confirm shows the fee actually paid.
- **Bridge deposit address**: on both the wallet page and the bridge page, the 0x address must be 0x plus exactly 40 hexadecimal characters and not all zero; a mixed-case address must carry a correct checksum, and is refused if the page cannot check it (the checking library did not load). It is checked when the button is set and again at the start of the deposit, before the node is asked anything. A bridge deposit is paid from one address; if no single address holds enough, the page now says the largest amount one address can deposit (or send) right now, and offers that.
- **Payments are tied to one network**: while a deposit or a send is running, or a Full Node send waits for Confirm, the DIL / DilV switch is locked ("Finish or cancel the current payment before switching network"), and so is the Light / Full Node switch ("... before switching mode"); the deposit and the light send also stop, before signing and before broadcast, if the network changed by any other route. In Full Node mode the deposit asks the node which network it is on (`getblockchaininfo`, `"chain"`: `mainnet` for DIL, `dilv` for DilV) and refuses when it is not the deposit's, so a host and port typed in Settings can no longer send one chain's coins to the other chain's bridge address.
- **One input cap**: a browser-wallet payment uses at most 93 coins: the node's 1,000,000-byte transaction limit would allow 188, but the web server in front of it refuses a request body over 1 MiB, and 93 inputs is the most whose broadcast request fits with a 5% margin. Coin selection, the "most it can send" offer and the bridge deposit all honour it, and the message names the cap and the largest amount that fits.
- **Full Node deposit amounts**: a coin amount reported by the node is converted to ions exactly (it used to read a coin of 10,000 or more as that many ions); an amount the page cannot read exactly stops the deposit. Same fix on `bridge.html`.
- **Full Node deposit change**: change below 0.0005 is no longer made into an output the node refuses; it goes to the fee and the fee shown is the fee paid. A deposit below 0.0005 is refused before anything is built. The light wallet and the Full Node deposit now follow the same rule.
- **Unreadable addresses**: when a coin listing fails (for example a rate limit), the page says so and asks the customer to try again, instead of reporting no coins or no address that can pay.
- **Wallet page text**: error text and transaction ids that come from the node are written as text, never as HTML, on the send and deposit paths. The 1,000-coin messages no longer claim that 1,000 coins can be used in one transaction.

### Changed
- **RPC `getrawtransaction`**: looks a transaction up the way Bitcoin Core does: mempool, then the transaction index, or (optional `blockhash`, third positional parameter or the `blockhash` key) that one block only; positional verbosity is now honoured (`[txid, verbose, blockhash]`, `verbose` a boolean or 0/1; any other value is refused, where it used to be silently ignored); with a `blockhash` the mempool is not consulted. On a node WITHOUT `--txindex` a confirmed transaction is no longer found unless `blockhash` is given; the error is Core's ("No such mempool transaction. Use -txindex or provide a block hash to enable blockchain transaction queries"). An index that is still syncing, corrupted, or unverifiable answers with its own error, not "not found". Seeds, explorer hosts and relayer hosts run `--txindex` from v4.6.0 (enable it and let it finish syncing BEFORE the new binary serves those hosts). The limit is 60 per minute per IP (burst 10), down from 500 per minute. Only loopback (127.0.0.1, ::1) is exempt: cross-host callers, seed nodes included, are limited on this method.
- **RPC `gettransaction`**: transactions the wallet owns are still found without `--txindex` (the wallet's recorded height names the block to read); any other confirmed transaction uses the same rule as `getrawtransaction` (mempool, transaction index, or the optional `blockhash` block). The shape of the response, including the `wallet` block and `details`, is unchanged. The `blockhash` parameter is by name only here (Core's `gettransaction` has none); a string in positional slot 2 is refused with "blockhash must be passed by name for gettransaction" instead of being ignored. The txid is read with the JSON parser (named `txid` or the first array element).
- **REST `/api/v1/tx/{txid}`**: answers from the mempool or the transaction index only (no scan of recent blocks); 60 per minute per IP. The order is mempool, then the initialisation check (no chain tip answers 503), then the index. 404 means the transaction is not there; an index that is still syncing, corrupted or unverifiable answers 503 with the reason.
- **REST `/api/v1/balance/{address}` and `/api/v1/utxos/{address}`**: 30 per minute per IP (burst 10); cross-host seed traffic is limited the same way. One UTXO-set scan runs at a time; a request that needs a scan while another is running gets HTTP 503 with `Retry-After: 2`. A scan keeps at most 1000 matches (the `/utxos` response limit, reported as `truncated`); `/balance` is summed over every match while the set is read, so it is never cut short. Confirmed results are cached per address and UTXO-set view (the set's own commit generation) for up to 15 seconds; confirmations and coinbase maturity are counted from that view's height. With no chain tip yet (chain not initialised) these answer 503, bounded to 50,000 cached matches in total (mempool-dependent fields are computed per request).

### Changed (node start-up and wallet restore)
- **Seed attestation start-up check**: a node that holds a seed attestation key but whose `--externalip` matches no configured seed now exits at start-up (it used to log a warning and continue, silently dropping out of the attestation quorum). Pass `--attestation-seed=0` (or `attestation_seed=0` in the config file) if the node carries a key but is not a seed; an explicit `=0` always wins, even when `--externalip` matches a configured seed, and it also bypasses the key-mismatch abort (a key that does not match the resolved seed slot), so only use it on a node that is not a seed. An invalid `attestation_seed` value in the config file now exits with a non-zero status. `--attestation-seed=1` without a usable key also exits. Relay-only nodes that ran a v4.4.x release created a seed attestation key automatically (a v1 plaintext file). Such a key on a non-seed relay, with `--externalip` matching no configured seed and the key matching no configured seed's key, now logs one WARNING and the node runs normally; a v2 (passphrase-protected) key on a non-seed relay still needs `--attestation-seed=0`, as does any node whose key is a configured seed's key but whose `--externalip` is wrong. Seeds should be started with `--attestation-seed=1`. `--attestation-seed=1` on a node that is neither `--relay-only` nor `--public-api` also exits, at configuration check, before the node opens any port or loads the wallet. A node with no key and no `--generate-seed-key` now logs INFO, not FATAL, and runs as a relay as before.
- **Wallet restore**: `--restore-mnemonic` now discovers used receive and change addresses (gap limit 20) and rescans the chain from genesis. `--rescan` (flag and `rescan` config key) is now honoured and forces a full rescan, discovering HD addresses first. The same discover-then-rescan step runs when a relay-only node loads an existing HD `wallet.dat` with `--rescan`. While rescanning, a payment to an HD address moves the derivation window forward (look-ahead of 20 addresses, as in Bitcoin Core), so addresses past the pre-derived window are recognised even when earlier ones were already spent; a locked (encrypted) wallet cannot derive, so the node reports that discovery was skipped and to unlock the wallet and run `rescanwallet`. `--restore-mnemonic` with an existing, loadable `wallet.dat` now exits instead of being ignored: move `wallet.dat` aside first. `--restore-mnemonic` together with `--relay-only` (which never creates or restores a wallet) also exits with an error instead of being ignored. A locked wallet now reports the "could not look ahead" warning only when a derivation was actually needed.

### Fixed (node start-up and wallet restore)
- **UTXO set**: a block that fails to apply no longer leaves its partial UTXO counters in memory, where they were written to disk on the next flush or close; the same now holds for a block undo that fails during a reorganisation.

---

## [v4.0.17] — 2026-04-21

### Added
- **Digital DNA propagation** now functions on DIL for the first time. Three-stage fix shipping together:
  - Phase 1 — receiver accepts progressively enriched DNA for already-registered MIKs; sender re-broadcasts on local enrichment; discovery refreshes stale records.
  - Phase 1.1 — relay seeds can dim-fill missing dimensions on behalf of unmapped peers while preserving data provenance (core fields stay authoritative to the miner).
  - Phase 1.2 — discovery now sources known MIKs from the DNA registry (plus the legacy VDF cooldown tracker), unblocking the discovery loop on DIL where the cooldown tracker was always empty.
- **Mining**: MIK registration PoW is now persisted to `mik_registration.dat` and restored on startup. Miners no longer re-solve the ~25-minute 28-bit PoW after a chain wipe or restart.
- **Node**: `--reset-chain` flag wipes chain-derived state (blocks, chainstate, headers, dna_registry, dfmp_identity, dna_trust, wal, mempool, DFMP heat files) while preserving wallet, MIK registration, peers, and configs. Requires typing `RESET` to proceed, or `--yes` for scripts.
- **Consensus**: peers sending headers with timestamps far in the future now receive misbehavior penalty (20 points / offense, ban after 5) instead of being silently tolerated.
- **Wallet RPC**: `gettransaction` now returns a top-level `wallet:{category, amount, fee, to_address, time}` block and a Bitcoin-Core-style `details[]` array, enabling forensic enumeration of outbound sends.

### Fixed
- **Mining dashboard**: `blocks_accepted` counter is now rebuilt from the canonical chain via connect/disconnect callbacks. The previous optimistic counter overcounted DilV blocks 4–5× because lowest-VDF-output tiebreaks routinely displace a briefly-tip block. The dashboard now shows `accepted · submitted` session-scoped values.
- **Wallet coin selection**: size-aware with a 999 KB per-transaction cap. Prevents building 50 MB sends that the mempool would reject, and returns a distinct "consolidate first" error instead of failing silently later.
- **Wallet fee estimator**: `EstimateDilithiumTxSize` no longer underestimates by 2 bytes when input/output counts cross 252 (varint boundary) — fixes self-rejected sends at high input counts.
- **Wallet REST API**: `/api/v1/utxos` and `/api/v1/balance` now filter UTXOs that are already spent by in-flight mempool transactions. Light wallets no longer broadcast double-spend attempts after the first send.
- **Light wallet JS**: floors fee rate at consensus minimum (5000 ions/KB) so a buggy server response cannot produce sub-consensus broadcasts. Connection manager fallback raised from 1000/500 to 5000/5000.
- **Wallet UX**: custom RPC port now persists per-chain across DIL ↔ DilV toggles. Previously the toggle overwrote the port from a hardcoded table.
- **Wallet persistence**: outbound sends are now saved synchronously on record. Previous "mark as dirty" stub silently dropped send history if the process was killed before a block-triggered flush.
- **Consensus auto-rebuild (BUG #277)**: chain-wipe helper now also clears `dfmp_identity/`, closing a footgun where stale identity state caused a Reference-coinbase emit before the registration block existed on the rebuilt chain.

### Changed
- **VDF tip-swap logs** on DilV are now gated behind `--verbose`. They fire ~5/min at normal steady state and were flooding the console while contending for `cs_main` against the REST API thread.
- **`getchaintips` RPC**: filters out stale tips more than 100 blocks behind the active tip to prevent unbounded accumulation of orphaned VDF competing blocks.
- **Mining outcome messages** (`BLOCK CONFIRMED!` / `BLOCK NOT SELECTED`) are now deferred until the round is settled — i.e. a child block has been connected on top of the candidate. Previously DilV's lowest-VDF-output tiebreak could displace a same-height tip block within ~2-15s, so users saw "Your block won this round!" followed by no reward — eroding trust. Same fix applied to DIL's RandomX and VDF block-found paths. Loss messages use friendly plain-English tone (no "orphaned"/"reorged out" jargon).
- **`MINING REWARD CREDITED!` message** is now deferred via the wallet's per-block callback. Only one message per settled height instead of 3-8 messages from transient tip-swap reorgs. Disconnects of pending notifications drop them silently.

### Security
- **New checkpoints added** to lock in canonical chain history and accelerate IBD:
  - DIL: height 44,000 → `0000002751fc99551f4fce1f2e92053b2432788f1dc12412fd81223204d11377`
  - DilV: height 36,500 → `3a6c72ee0ac27508fe82b76ed561dc93bc52ee5a26825cbf3f693bbc7070fd63`
  - `dfmpAssumeValidHeight` raised on both chains to match (skips signature validation below the assume-valid line during IBD).
  - Verified consensus across all 4 mainnet seeds (NYC, LDN, SGP, SYD) before locking in the hashes.

### Infrastructure / Developer
- Repo hygiene: build artifacts, release tarballs, session docs, scratch scripts, and screenshots untracked. Repo-hygiene CI check added to prevent cruft regression.
- Dependabot config hardened against consensus-breaking auto-bumps.
- Documentation refresh: authoritative `BUILDING.md` and `RELEASING.md`; updated `CHANGELOG.md` legacy link; `THREAT-MODEL.md` refreshed for mainnet-live posture.
- Line endings pinned via `.gitattributes` (`eol=lf`).
- New scripts: `consolidate-wallet.py` for Tier 1 UTXO consolidation; explorer API helpers committed from NYC.

### Notes for miners
- **Required action**: none. Run the new binary and mining continues normally.
- **Benefit**: Digital DNA coverage (bandwidth, clock drift, thermal) should begin climbing as your node broadcasts enriched samples and accepts them from peers. Check your own DNA coverage with `getmydigitaldna` and network-wide stats with `getdnamonitor`.
- **One-time save**: MIK registration PoW now persists, so subsequent restarts or `--reset-chain` runs do not re-mine the 25-minute PoW.

---

## [v4.0.16] — 2026-04-13

### Fixed
- Node no longer exits with status 141 when a peer socket closes mid-write; `SIGPIPE` is now ignored process-wide.

## [v4.0.15] — 2026-04-12

### Added
- `--quiet` flag and richer `--verbose` gating so default logs are clean and actionable.
- Clearer block-lifecycle messages for both DIL and DilV during mining.
- Improved VPN/datacenter error message; mining guide refreshed to match.

### Fixed
- DilV wrapper now uses an absolute path so auto-restart picks up the correct binary version.

## [v4.0.14] — 2026-04-11

### Fixed
- Long-running Linux nodes no longer OOM: `malloc_trim` + per-thread arena limit applied (systemic leak workaround).
- Wallet UTXO consolidation now sends to the intended address; explorer no longer counts immature outputs as confirmed balance.
- Consensus: DFMP preflight added to VDF distribution replacement (BUG #285).
- DilV: raised `dfmpAssumeValidHeight` to 18,700 and added checkpoint (BUG #285 follow-through).
- Wallet: chain switching, password persistence, and general UX polish.

## [v4.0.13] — 2026-04-10

### Added
- REST/RPC: `dumpprivkey` and `importprivkey` for key portability.
- Wallet: `sendtoaddress` accepts optional `from_address` to constrain the spending wallet.
- Bridge: additional REST API features for balance and history queries.

### Fixed
- Digital DNA: thermal, bandwidth, and clock-drift dimensions collect correctly on all platforms.
- Digital DNA: false-positive Sybil-cluster from empty perspective data eliminated.
- Logging: removed duplicate timestamp; mining address shown in startup banner.

### Changed
- Verbose logging cleanup across network/sync code.

## [v4.0.12] — 2026-04-09

### Added
- Wallet: one-click **Optimize** button for UTXO consolidation.

### Fixed
- Windows: graceful shutdown when the console window is closed.
- Windows: PID-file false positive when the OS reused a PID for an unrelated process.
- CI: resolved all remaining fuzz-target build failures blocking audit-readiness.

### Changed
- Updated Telegram links; added Mastodon verification.

## [v4.0.11] — 2026-04-08

### Security
- Added hard checkpoints at **DIL height 40,000** and **DilV height 15,000**.

### Fixed
- Mining: attestation deadlock resolved when DNA was not yet cached (BUG #284).
- Bridge: prevented SQLite binding error in `get_block_hash` fallback path.
- Mempool: transactions are now preserved across VDF distribution reorgs.

## [v4.0.10] — 2026-04-06

### Fixed
- IBD: skip MIK-ban check during initial block download to prevent sync stalls.
- IBD: store below-checkpoint headers to prevent fresh-sync stalls.
- DIL: attestation + DNA binding correctly wired for the height-40,000 activation.
- Networking: capped DEDUP misbehavior penalty so IBD clients are not banned by honest duplicates.

## [v4.0.9] — 2026-04-05

### Added
- Explorer: address-prefix search.

### Fixed
- DIL: raised `dfmpAssumeValidHeight` to 34,000 to match checkpoint placement.
- Mining: added IBD check to the RandomX `startmining` RPC so miners don't waste work on stale tips.
- DilV: raised checkpoint to 8,370 (covers all pre-ban blocks).
- DilV: skip MIK-ban + cooldown during IBD for checkpointed blocks (BUG #284).

## [v4.0.8] — 2026-04-03

### Added
- Sybil defense Layer 2 (MIK expiration) and Layer 3 (registration rate limit).
- Bridge: arb bot hardened with slippage protection and timing jitter.
- Website: auto-detects DIL vs DilV chain and shows the correct unit.

### Fixed
- REST API: strict P2PKH script matching in balance endpoint.
- Packaging: bootstrap script rewrite + safety checks in release scripts.
- DilV: stale-attestation refresh in template builder (BUG #283).
- Seeds: `--externalip` passed so seeds report the correct `seed_id`.

## [v4.0.7] — 2026-04-03

### Added
- DilV Sybil defense: Phases 2A, 4, 5.
- Wallet: encryption warning banner and "forgot password" hints.
- Explorer: Dev Fund address labeled on the holders page.

### Fixed
- IBD: fork detection suppressed during bulk IBD (BUG #282).
- Networking: all `Misbehaving()` calls now tagged with misbehavior type for ban diagnostics.
- Wallet: password validated at prompt; requirement relaxed from 16 to 8 characters.
- Wallet: HD scan now covers both chains and change addresses; address panel supports light mode.

## [v4.0.6] — 2026-04-01

### Security
- DilV: added checkpoint at height 2,961 to reject the exploit chain.

## [v4.0.5] — 2026-04-01

### Security
- DilV: reverted stall exemption; reduced cooldown window from 1,920 to 200; raised consecutive-miner stall threshold from 600 s to 3,600 s; added checkpoint and full Sybil defense following the 97-MIK round-robin attack.
- DilV: permanently-invalid blocks are now skipped in `ProcessNewBlock`.

### Added
- Wallet: lock/switch wallet and unlock from welcome screen.
- Service worker: network-first policy; HD scan for both chains and change addresses.

## [v4.0.4] — 2026-03-30

### Added
- Website: live peer-count and network-stats on landing page (no more hardcoded values).
- Website: mobile-responsive design across all pages.
- Mining guide page added; mining calculator rebranded to gold/black.

### Fixed
- Genesis height bug in HD wallet dashboard.
- Mining address UX.
- Explorer includes pre-fund in DilV circulating supply; pulls real difficulty from nodes API.

## [v4.0.3] — 2026-03-30

### Added
- PWA support for mobile wallet installation.
- Standalone web wallet: bridge deposits, HD scan, unlock prompt.
- WASM Dilithium rebuilt from reference implementation.

### Fixed
- BUG #281 suite:
  - Moved DNA hash-equality check outside `skipValidation`.
  - Moved attestation check outside `skipValidation` so it runs during VDF reorgs.
  - Raised DilV `dfmpAssumeValidHeight` to 2,000; added checkpoint fix.
  - Corrected `seedAttestationActivationHeight` vs `dfmpAssumeValidHeight` mix-up.
  - Unblocked DilV IBD past block 1,078.
- Stale `skipValidation` comments removed from `chain.cpp`.

## [v4.0.2] — 2026-03-29

### Fixed
- **Root cause of IBD rejection (BUG #280)**: cooldown is now correctly enforced during reorgs. This was the top IBD blocker reported by miners post-v4.0.0.

## [v4.0.1] — 2026-03-29

### Fixed
- IBD: assume-valid raised to 5,000; startup re-validation skipped below it.
- IBD: stall timeout race with RandomX header processing.
- IBD: undo cooldown-tracker state during re-validation.

### Added
- Cooldown and attestation trace logging for IBD investigation.

## [v4.0.0] — 2026-03-28

The first v4 release shipped the **DilV chain reset** and the **DIL residential-attestation activation at height 40,000**.

### Added
- **DilV chain reset** with DNA-bound registration PoW and mandatory DNA from genesis.
- **Mainnet seed attestation** pubkeys + 4-seed Byzantine (3-of-4) tolerance.
- Miner identity resolution and peer analysis added to the forensic tool.
- `getfullmikdistribution` now includes MIK-to-address mapping; `getblock` exposes MIK.
- Seed attestation activated on DilV testnet at height 15.

### Changed
- Coinbase `scriptSig` limit raised from 6 KB to 20 KB to accommodate Dilithium attestations.
- Dev fund / dev reward split across 3 bridge wallets; pre-fund bookkeeping updated.
- Explorer: shows pre-fund supply percentage; labels the bridge wallet.

### Fixed
- Seed attestation pubkeys were being read from the private-key offset — corrected.
- Auto-recollect attestations when a block is rejected.
- DilV genesis timestamp corrected to March 28, 2026 UTC.
- Genesis block exempt from the attestation check (height 0).
- DNA P2P discovery: rate-limit collision + misbehavior penalty resolved.

---

## Earlier releases

v3.9.0 and earlier (~March 2026 and before) are documented via git tags and
commit messages. Run `git log --oneline --tags --no-walk --decorate` or view
[github.com/dilithion/dilithion/releases](https://github.com/dilithion/dilithion/releases)
for a chronological list.

Key pre-v4 milestones:

- **v3.8.0–v3.9.0** (mid-March 2026): mempool propagation fixes, DilV 97-MIK Sybil incident response, stall-exemption removal, dual-window cooldown, protocol bump.
- **v3.7.x** (early March 2026): Digital DNA live on mainnet at height 30,000 (DIL); DilV active from genesis; 148+ DNA unit tests; 5-layer Sybil defense architecture live.
- **v3.6.x** (late Feb / early March 2026): Timestamp validation hard fork at DIL height 24,500 (600 s future-time limit); ASERT re-anchor.
- **v3.0.x** (Feb 2026): Bridge to Base L2 mainnet live (wDIL + wDilV ERC-20 contracts, Aerodrome pools, relayer); explorer live at explorer.dilithion.org.

Pre-v3 content previously in this file has been archived to
[docs/CHANGELOG-LEGACY.md](docs/CHANGELOG-LEGACY.md).

[Unreleased]: https://github.com/dilithion/dilithion/compare/v4.0.16...HEAD
[v4.0.16]: https://github.com/dilithion/dilithion/compare/v4.0.15...v4.0.16
[v4.0.15]: https://github.com/dilithion/dilithion/compare/v4.0.14...v4.0.15
[v4.0.14]: https://github.com/dilithion/dilithion/compare/v4.0.13...v4.0.14
[v4.0.13]: https://github.com/dilithion/dilithion/compare/v4.0.12...v4.0.13
[v4.0.12]: https://github.com/dilithion/dilithion/compare/v4.0.11...v4.0.12
[v4.0.11]: https://github.com/dilithion/dilithion/compare/v4.0.10...v4.0.11
[v4.0.10]: https://github.com/dilithion/dilithion/compare/v4.0.9...v4.0.10
[v4.0.9]: https://github.com/dilithion/dilithion/compare/v4.0.8...v4.0.9
[v4.0.8]: https://github.com/dilithion/dilithion/compare/v4.0.7...v4.0.8
[v4.0.7]: https://github.com/dilithion/dilithion/compare/v4.0.6...v4.0.7
[v4.0.6]: https://github.com/dilithion/dilithion/compare/v4.0.5...v4.0.6
[v4.0.5]: https://github.com/dilithion/dilithion/compare/v4.0.4...v4.0.5
[v4.0.4]: https://github.com/dilithion/dilithion/compare/v4.0.3...v4.0.4
[v4.0.3]: https://github.com/dilithion/dilithion/compare/v4.0.2...v4.0.3
[v4.0.2]: https://github.com/dilithion/dilithion/compare/v4.0.1...v4.0.2
[v4.0.1]: https://github.com/dilithion/dilithion/compare/v4.0.0...v4.0.1
[v4.0.0]: https://github.com/dilithion/dilithion/releases/tag/v4.0.0
