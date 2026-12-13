# Upstream reference text — READ-ONLY, NOT COMPILED

Bitcoin Core `src/index/` files fetched verbatim so the port in `../tx_index.*`
and `../coinstatsindex.*` can be reviewed against a PINNED text (contract
`tx-index-pnext-race` AC-11: the port-reviewer's divergence ledger is against
this artifact, not against "master").

| file | fetched from | fetched | sha256 |
|---|---|---|---|
| base.h | https://raw.githubusercontent.com/bitcoin/bitcoin/master/src/index/base.h | 2026-09-18 | 32091e48d12a1075a3a9bcc2c562096913213a1ad70472a9be2bc45907afaa78 |
| base.cpp | https://raw.githubusercontent.com/bitcoin/bitcoin/master/src/index/base.cpp | 2026-09-18 | 414681dddc7bf85bb7693f5951c1ed81207b3243749aa20523d13dd1527bb217 |
| txindex.h | https://raw.githubusercontent.com/bitcoin/bitcoin/master/src/index/txindex.h | 2026-09-18 | 0f0819bc2a67dd3e4d6042e4bd747965b6525fe29812c2d0271dfd169d3ece39 |
| txindex.cpp | https://raw.githubusercontent.com/bitcoin/bitcoin/master/src/index/txindex.cpp | 2026-09-18 | 83658ff5184b126d157e8150b7b096725b5f93fef8000b8c3d2edd45705d49f1 |
| coinstatsindex.cpp | https://raw.githubusercontent.com/bitcoin/bitcoin/master/src/index/coinstatsindex.cpp | 2026-09-18 | ddc0a760a9a7990dfd2df3c8725c1120d85a30db68b7d57871988f10c48e2fb3 |

`bitcoin/bitcoin` master head at fetch time: `0e9018e8b65611b0769545e177110e4b7fc51244`.
Last commit touching `src/index/base.cpp` at fetch time: `9b2299514028f5055d4314e402776cbb45c5f538`
(GitHub API `commits?path=src/index/base.cpp&per_page=1`).

These files carry their own MIT licence headers. The Makefile does not list
this directory; nothing here is built. Do not edit them — re-fetch and update
the table if the reference is ever moved forward.
