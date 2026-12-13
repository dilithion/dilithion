#!/usr/bin/env python3
"""
check_activation_gates.py -- AC-12 source guard for the v4.6.0 activation
discipline (D-DIL-2026-09-24-7; src/consensus/activation.h).

Checked over src/ (src/test/ excluded). Every check below reads a LEXED view
of each file: comments and the CONTENTS of string / char literals are blanked
(so neither can supply or hide a token), backslash-newline splices are joined
first, and `#if 0` / `#if false` branches are blanked. Positions, brackets and
line numbers are kept, so a check can ask STRUCTURAL questions (which `if`
controls this call, which function encloses it) rather than "is a token
nearby".

 (1) TIER-G DOMINATION. Every non-test occurrence of a tier-G predicate
         TxRules::IsValidTxVersion           (G1)
         TxRules::IsTimeBasedRelativeLock    (G2)
         TxRules::RelativeBlockLockSatisfied (G3)
         TxRules::HeightLockTimeSatisfied    (G10)
         CheckCoinbase(                      (G5, CBlockValidator::CheckCoinbase)
     is either a POLICY site pinned by identity in check (11), or a CALL that
     the activation predicate DOMINATES. A call is dominated only when an
     `if` whose controlling condition carries a gate conjunct either contains
     the call in that condition, or contains the call in its BRACED then-body
     (walking outward through blocks, loops and nested ifs; an else-branch, a
     lambda body or a function boundary ends the walk). The condition must be
     a top-level `&&` chain (no top-level `||` or `?:`), and no preprocessor
     directive may sit between the `if` and the call. When the call is IN
     the condition, that `if` must have no else-branch and its then-branch
     must end in a `return` other than `return true` (the rejection), since
     an else or fall-through path runs when the gate is OFF. A gate
     conjunct is one of:
         NAME                                a canonical gate bool, below
         V460RulesActive(...)
         V460RulesMayApply(S)                S a canonical state
         S == V460RuleState::ACTIVE          (either order)
     where a canonical gate bool / state is a variable declared ONCE in the
     SAME function, before the call, as exactly
         const bool NAME = V460RulesMayApply(S) | V460RulesActive(...)
         const V460RuleState NAME = V460RulesState(...) | V460RulesStateAtSeam(...)
     with no other binding of that name in the function (no reassignment,
     shadowing declaration, parameter or lambda capture). So a nearby token
     (`bool v460Apply = false;` above an unconditional reject) is not a gate.
     `S == V460RuleState::UNKNOWN` is NOT a gate: a call dominated only by it
     is accepted solely at the pinned G5 UNKNOWN site of check (10), whose
     rejection must go through GatedReject (state-unavailable, not a
     verdict). A predicate name that is not called (address taken, alias,
     using-declaration) fails, and so does a declaration outside the pinned
     definition files.

 (2) F1 isolation: the activation predicate is NEVER read by the DilV
     window-cap / cooldown / VDF-rule code (the F1 redesign is a loosening and
     stays ungated): no V460Rules* / V460RuleState / v460Apply / v460 token,
     and no #include of consensus/activation.h, in vdf_validation.* or
     cooldown_tracker.* (both pinned to exist); in chain.cpp no such token
     outside ConnectTip's work belt, and exactly BELT_ACTIVATION_READS inside
     it (currently 0).

 (3) The gate reaches every connect path at the block's OWN height:
     ConnectBlockChecks is CALLED exactly twice in non-test code, by
     CChainState::ConnectTip (consensus/chain.cpp, height pindex->nHeight,
     as the whole condition of `if (!ConnectBlockChecks(...))`) and by
     CheckBlockTemplate (consensus/connect_checks.cpp, height nHeight, as the
     whole condition of `if (ConnectBlockChecks(...))`). ApplyBlock, the one
     place a block mutates the UTXO set, is called exactly once in non-test
     code, inside ConnectTip, AFTER that ConnectBlockChecks call.

 (4) Miner = validator for the C-3 heat math (G6, AC-7): the validator
     (consensus/pow.cpp) and every miner mirror (miner/controller.cpp and both
     node mains) call DFMP::DfmpSaturatingMathActive, and
     dfmpOverflowFixActivationHeight is named in code only inside
     DfmpSaturatingMathActive (dfmp/dfmp.cpp), in core/chainparams.h (the
     field declaration and ValidateActivationHeights), and in
     core/chainparams.cpp only as `params.<field> = <integer>;`.

 (5) One height, one reader: v460ActivationHeight is named in code only in
     V460RulesState / V460RulesStateAtSeam / CoinbaseMaturityForCoin
     (consensus/activation.h), in core/chainparams.h (declaration,
     ValidateActivationHeights) and in core/chainparams.cpp as
     `params.<field> = <integer>;`. Exception, by design: this rule pins who
     may READ the height field. It does not pin who may CALL
     CoinbaseMaturityForCoin; the helper takes the coin's creation height, so
     a caller cannot read the field, and the seven maturity sites are covered
     by the COINMAT suite (coinbase_maturity_activation_tests) and its mutant
     run, not by this guard. P5: the removed
     bool seam V460RulesApplyAtSeam is named nowhere in code.

 (6) Startup refusal (AC-1, P4): in each node main, ValidateActivationHeights
     is named exactly once, inside main(), directly in the controlling
     condition of an `if` that is a top-level `||` chain in which the call
     appears NEGATED (`!p->ValidateActivationHeights(err)`) and every other
     disjunct is a null test (`X == nullptr`); the BRACED body's last
     top-level statement is `return 1;`. An inverted condition, an ignored
     result, an `&&`-weakened condition, or a `return 1;` outside the failing
     branch fails.

 (7) Miner = validator (P1, AC-7): every CALL of an unchecked template
     builder (BuildMiningTemplateUnchecked in the two node mains,
     CreateBlockTemplateUnchecked in miner/controller.cpp), qualified or not,
     sits DIRECTLY in the body of a lambda (`return NAME(...)`) that is the
     FIRST argument of BuildSelfCheckedTemplate(, inside the file's checked
     builder (BuildMiningTemplate / CMiningController::CreateBlockTemplate);
     exactly one such call per file. A reference that is not a call (a
     function pointer, an alias) fails; a declaration is accepted only in
     the files that own the builder. BuildSelfCheckedTemplate itself must
     call CheckBlockTemplate.

 (8) Fail-closed work-belt markers: chain.cpp carries the begin and end
     markers exactly once each, both inside COMMENTS, both inside
     CChainState::ConnectTip, end after begin, and exactly BELT_SPAN_LINES
     lines apart. Moving either marker (growing check (2)'s exempt region)
     fails until the pin is updated.

 (9) VDF miner (H-1, P6), miner/vdf_miner.cpp pinned to exist. In the
     function that stamps the block, in this order: an
     `if (!havePrevTime) { ... continue; }` drop; the VDFMinerGraceSeconds(
     call; exactly
       const std::optional<uint32_t> stampTime = VDFMinerStampTime(GetTime(), havePrevTime, prevTime, minGap);
     then `if (!stampTime) { ... continue; }`; `std::optional<CBlock>
     stamped = VDFMinerBlockForStamp(`; `if (!stamped) { ... continue; }`;
     `block = *stamped;`; `block.nTime = stamp;`. `stamp` is bound once
     (`uint32_t stamp = *stampTime;`), and `block.nTime = stamp;` is the ONLY
     write of any nTime in the file (so no GetTime(), cast or not, reaches a
     block's nTime). Both node mains hand vdf_miner.SetTemplateProvider( a
     lambda whose whole body is `return BuildMiningTemplate(...);` (the
     self-checked builder, never an unchecked one). Fold round 4: both the
     `!havePrevTime` and the `!stampTime` drop must WAIT before their
     `continue` -- a braced `{ EpochOfflineScope NAME(&g_chainstate);
     m_epochCV.wait_for(LOCK, std::chrono::seconds(N), ...` with N a positive
     literal -- since the same parent and clock fail the same way next round,
     and an immediate `continue` re-runs a VDF only to drop it again.

 (10) POSITIVE INVENTORY of the gated seam, consensus/connect_checks.cpp,
     inside ConnectBlockChecks (text compared with whitespace removed):
       gate    const V460RuleState v460 = V460RulesState(Dilithion::g_chainParams, nHeight);
               const bool v460Apply = V460RulesMayApply(v460);
               GatedReject's body is exactly: error = why; if (v460 ==
               V460RuleState::UNKNOWN && pfStateUnavailable)
               { *pfStateUnavailable = true; } return false;
       G1      in the per-tx loop, outside `if (!isCoinbase)`:
               if (v460Apply && !TxRules::IsValidTxVersion(tx->nVersion)) { return GatedReject(
       G11     G11 reserved transaction-id range (connect_checks.cpp, tier G):
               in the per-tx loop, outside `if (!isCoinbase)`:
               if (v460Apply && IsUndoRangeTxid(txid)) { return GatedReject(
               in the per-input loop (inside `if (!isCoinbase)`):
               if (v460Apply && IsUndoRangeOutpoint(txin.prevout)) { return GatedReject(
               and the log-only line below the height: the two counting branches
               `if (v460 == V460RuleState::INACTIVE && IsUndoRange...(...)) {` (the only
               calls of these predicates not under the gate; each exactly once) and
               `if (g11Inputs + g11Ids >= 1) {` at the success exit, once.
       G10     in `if (!isCoinbase)`:
               if (v460Apply && !TxRules::HeightLockTimeSatisfied(*tx, static_cast<uint32_t>(nHeight))) { return GatedReject(
       G2/G3   in the per-input loop, inside
               if (v460Apply && TxRules::RelativeLockApplies(tx->nVersion, txin.nSequence)) {
               both  if (TxRules::IsTimeBasedRelativeLock(tx->nVersion, txin.nSequence)) { return GatedReject(
               and   if (!TxRules::RelativeBlockLockSatisfied(static_cast<uint32_t>(nHeight), spentHeight, req)) { return GatedReject(
       G5      after the per-tx loop: if (v460 == V460RuleState::ACTIVE) {
               if (!blockValidator.CheckCoinbase(...)) { ... return false; } }
               else { if (!CheckCoinbaseValueCap(...)) { return false; }
               then if (v460 == V460RuleState::UNKNOWN) {
               if (!blockValidator.CheckCoinbase(...)) { return GatedReject( } }
     Each exactly once. Deleting or rewording any of them fails the census.

 (11) POLICY sites pinned by IDENTITY: (file, enclosing function or
     <declaration>, predicate) -> count. A new call, a moved call, or a
     deleted policy check changes the table and fails until POLICY_SITES is
     updated, which forces the author to say which kind the call is. The
     history-replay tool is pinned the same way (no blank cheque) and must
     define main(), so it cannot be linked into a node binary (a second main
     would not link).

 (12) Tri-state non-optional (P7): ConnectBlockChecks is declared exactly
     once (consensus/connect_checks.h) and defined exactly once
     (consensus/connect_checks.cpp), each with 7 parameters, the third
     `int nHeight` and the sixth exactly `bool* pfStateUnavailable` with NO
     default; no other non-test file declares it. Every non-test call
     passes, as its sixth argument, `&NAME` where NAME is a local declared
     `bool NAME = false;` in the calling function and read again after the
     call (the state-unavailable answer is consulted). No non-test file
     includes test/connect_checks_test_util.h (the test-only five-argument
     overload).

 (13) One predicate for G7 (P2): nBitsConnectInvariantHeight is named in
     code only in core/chainparams.h (declaration, ValidateActivationHeights,
     NBitsConnectEqualityInForce) and in core/chainparams.cpp as
     `params.<field> = <integer>;`; CChainState::ConnectTip and
     CIbdCoordinator::DefaultVerifyBackingBlock (node/ibd_coordinator.cpp) each call
     NBitsConnectEqualityInForce(.

 (14) The instrument fails CLOSED (exit 2, COULD NOT RUN): a pinned file is
     missing; os.walk reports an error (onerror); a symlinked directory
     would be skipped; a file cannot be read; or a relevant file cannot be
     lexed or bracket-matched (unterminated literal or block comment,
     malformed raw string, trigraph ??/, unbalanced brackets or #if).
     "Relevant" = pinned, or its spliced text names any identifier this
     census tracks; a file that names none of them cannot hold a call to
     them (macros aside, see below).

LEXICAL LIMITS -- what a PASS does NOT prove. This is a text census over
lexed source, not a compiler front end; it matches how the code is SPELLED.
It cannot see:
  - a call through a macro (`#define REJ(tx) TxRules::IsValidTxVersion(tx)`
    is caught, being a call spelled out in the directive line, but a macro
    that PASTES the name together, or a wrapper macro around a gate or
    around the whole `if`, is not understood);
  - an indirect call that never spells the name: a function pointer or
    std::function received from another translation unit, a virtual call,
    a template parameter, std::invoke through a pointer-to-member;
  - dataflow out of a gated body: a predicate result stored in a variable
    inside `if (gate) { ok = P(x); }` and acted on AFTER the if is judged
    by where the CALL sits, not by where its result is consumed;
  - aliasing of a gate's VALUE: that the state fed to V460RulesState is the
    block's own height is proven only at the pinned ConnectBlockChecks seam
    (check 10, which pins `nHeight` and check 12, which pins the parameter);
    elsewhere a canonical gate declared from the wrong height passes;
  - a gate in an unbraced then-statement (`if (g) if (!P(x)) ...`), an
    else-branch of a negated gate, a ternary, `and`/`or` spellings or a
    switch on the state -- these are all REFUSED as ungated (fail closed),
    never accepted;
  - preprocessor conditionals other than `#if 0` / `#if false`: both
    branches of any other #if are read as live, so a gate present in one
    branch only is judged as if both compiled (a directive between the `if`
    and the call is refused, see check 1);
  - whether a function the census pins is REACHED at run time: check (3)
    pins the ConnectTip call and the single ApplyBlock call, not that every
    network path calls ConnectTip (that is the tests' job);
  - identity inside a pinned function: POLICY_SITES pins (file, function,
    predicate) counts, so swapping one policy call for a connect-time call
    of the SAME predicate in the SAME function keeps the count.
The mutant table the self-test runs is the evidence for what IS caught; the
list above is what is not. A half-correct parser that reports CLEAN is worse
than an honest narrow check, so every construct the parser does not model is
refused, not guessed.

Exit 0 = all hold; 1 = a violation; 2 = could not run (see check 14).
--self-test builds a clean fixture that must PASS, positive-control fixtures
that must PASS, and one or more fixtures per check that must FAIL for the
stated reason, and exits non-zero unless every verdict is right.
--root DIR scans DIR/src instead of this checkout's src/ (real-tree controls
on a copy).
"""

import bisect
import os
import re
import sys
import tempfile

# --------------------------------------------------------------------------
# pins
# --------------------------------------------------------------------------
PREDICATES = ["IsValidTxVersion", "IsTimeBasedRelativeLock", "RelativeBlockLockSatisfied",
              "HeightLockTimeSatisfied", "CheckCoinbase", "IsUndoRangeTxid", "IsUndoRangeOutpoint"]
PRED_RE = re.compile(r"(?<![A-Za-z0-9_])(%s)(?![A-Za-z0-9_])" % "|".join(PREDICATES))

# (11) policy / definition sites by IDENTITY: file -> {(function or None, predicate): count}.
#      None = a declaration or definition (outside any function body).
POLICY_SITES = {
    # mempool / relay / RPC / template validator: strict at every height
    "consensus/tx_validation.cpp": {
        # (the public CheckTransactionBasic / CheckTransactionInputs are thin
        # wrappers over these bodies since P2, 049f6a92)
        ("CTransactionValidator::CheckTransactionBasicImpl", "IsValidTxVersion"): 1,
        ("CTransactionValidator::CheckTransactionInputsImpl", "HeightLockTimeSatisfied"): 1,
        ("CTransactionValidator::CheckTransactionInputsImpl", "IsTimeBasedRelativeLock"): 1,
        ("CTransactionValidator::CheckTransactionInputsImpl", "RelativeBlockLockSatisfied"): 1,
        # P2 (AC-6): the peer-scoring classifier's pre-check. Policy side: it
        # decides only whether a refusal is scored, never what is admitted.
        ("CarriesPolicyOnlyPart", "IsTimeBasedRelativeLock"): 1,
        # tier G11 policy tests (reserved transaction-id range): refused at every
        # height, never a block verdict; the classifier extends to match.
        ("CTransactionValidator::CheckTransactionBasicImpl", "IsUndoRangeTxid"): 1,
        ("CTransactionValidator::CheckTransactionBasicImpl", "IsUndoRangeOutpoint"): 1,
        ("CarriesPolicyOnlyPart", "IsUndoRangeTxid"): 1,
        ("CarriesPolicyOnlyPart", "IsUndoRangeOutpoint"): 1,
    },
    # tier G11 listing and lookup routes: skip by shape at every height
    # the node's own swap commands (policy only, every height): each refuses a reserved-range
    # funding outpoint; the signing handlers also test the id of what they signed
    "rpc/server.cpp": {
        ("CRPCServer::RPC_GetTxOut", "IsUndoRangeOutpoint"): 1,
        ("CRPCServer::RPC_DecodeHTLC", "IsUndoRangeOutpoint"): 1,
        ("CRPCServer::RPC_ClaimHTLC", "IsUndoRangeOutpoint"): 1,
        ("CRPCServer::RPC_ClaimHTLC", "IsUndoRangeTxid"): 1,
        ("CRPCServer::RPC_RefundHTLC", "IsUndoRangeOutpoint"): 1,
        ("CRPCServer::RPC_RefundHTLC", "IsUndoRangeTxid"): 1,
        ("CRPCServer::RPC_AcceptSwap", "IsUndoRangeTxid"): 1,
    },
    # tier G11 miner: a template's coinbase id is kept out of the reserved range. The controller's
    # builder refuses it (it signs nothing); each node builder signs the MIK data again, at most 3
    # extra times. Policy only, every height.
    "miner/controller.cpp": {
        ("CMiningController::CreateBlockTemplateUnchecked", "IsUndoRangeTxid"): 1,
    },
    # the VDF miner tests the id of the FINALISED coinbase (the proof changes the scriptSig)
    "miner/vdf_miner.cpp": {
        ("VDFMinerCoinbaseIdInRange", "IsUndoRangeTxid"): 1,
    },
    # BuildMiningTemplateUnchecked: 2 sites per main (F1): the re-sign loop condition and the post-loop builder refusal (policy, never a block verdict)
    "node/dilithion-node.cpp": {
        ("BuildMiningTemplateUnchecked", "IsUndoRangeTxid"): 2,
    },
    "node/dilv-node.cpp": {
        ("BuildMiningTemplateUnchecked", "IsUndoRangeTxid"): 2,
    },
    # tier G11 node wallet: coin choice skips a reserved-range coin; a signed transaction whose
    # id is in the range is signed again
    "wallet/wallet.cpp": {
        ("CWallet::GetAvailableBalance", "IsUndoRangeOutpoint"): 1,
        ("CWallet::ListUnspentOutputs", "IsUndoRangeOutpoint"): 1,
        ("CWallet::SignTransaction", "IsUndoRangeTxid"): 1,
    },
    # the TxRules predicate definitions
    "consensus/tx_validation.h": {
        (None, "IsValidTxVersion"): 1,
        (None, "RelativeBlockLockSatisfied"): 1,
        (None, "IsTimeBasedRelativeLock"): 1,
        (None, "HeightLockTimeSatisfied"): 1,
    },
    # tier G11 shape predicates: the definitions (the gated calls are in connect_checks.cpp)
    "node/utxo_set.h": {
        (None, "IsUndoRangeTxid"): 1,
        (None, "IsUndoRangeOutpoint"): 1,
        ("IsUndoRangeOutpoint", "IsUndoRangeTxid"): 1,
        ("CUTXOSet::ForEach", "IsUndoRangeOutpoint"): 1,
    },
    # CBlockValidator::CheckCoinbase definition / declaration
    "consensus/validation.cpp": {(None, "CheckCoinbase"): 1},
    "consensus/validation.h": {(None, "CheckCoinbase"): 1},
    # ARRIVAL coinbase-tax check (Phase 2.5): v4.5.2 ran this same predicate
    # at arrival on every non-fork block, so it is not a v4.6.0 tightening
    # NETH-4 fold R5: the body is ProcessNewBlockImpl (ProcessNewBlock is now a
    # thin wrapper that reports the result to the staged fork candidate); same
    # two sites, same count, new enclosing-function identity.
    "node/block_processing.cpp": {("ProcessNewBlockImpl", "CheckCoinbase"): 2},
    # history-replay tool: calls the shipped predicates on purpose; must
    # define main() (check 11), so it cannot be linked into a node
    "tools/check_tx_rules_history.cpp": {
        ("main", "IsValidTxVersion"): 1,
        ("main", "IsTimeBasedRelativeLock"): 1,
        ("main", "RelativeBlockLockSatisfied"): 1,
        ("main", "CheckCoinbase"): 1,
    },
}
TOOL_FILES = ["tools/check_tx_rules_history.cpp"]

# (2) F1-owned files (pinned to exist) and the activation tokens they must not read
F1_FILES = ["consensus/vdf_validation.cpp", "consensus/vdf_validation.h",
            "vdf/cooldown_tracker.cpp", "vdf/cooldown_tracker.h"]
F1_OPTIONAL = [r"consensus/vdf_window_rules\.(cpp|h)$"]
V460_TOKEN = re.compile(r"V460Rules|V460RuleState|(?<![A-Za-z0-9_])v460Apply(?![A-Za-z0-9_])|"
                        r"(?<![A-Za-z0-9_])v460(?![A-Za-z0-9_])")
CHAIN_BELT_BEGIN = "WORK is checked on EVERY connect path"
CHAIN_BELT_END = "single branding policy"
BELT_SPAN_LINES = 121          # end-marker line minus begin-marker line (cd790e0e: 3815 -> 3926;
                               # +10, the anchor-missing refusal + its comment, no activation read)
BELT_ACTIVATION_READS = 0      # activation tokens allowed inside the belt (G7 uses NBitsConnectEqualityInForce)
CONNECT_TIP = "CChainState::ConnectTip"

# (3) the callers of ConnectBlockChecks: (file, function, height argument, negated?)
CBC_CALLERS = {("consensus/chain.cpp", CONNECT_TIP, "pindex->nHeight", True),
               ("consensus/connect_checks.cpp", "CheckBlockTemplate", "nHeight", False)}
CBC_DECL_FILES = {"consensus/connect_checks.h": 1, "consensus/connect_checks.cpp": 1}
TEST_ONLY_HEADER = "connect_checks_test_util.h"

# (4) the C-3 predicate's required callers
C3_READERS = ["consensus/pow.cpp", "miner/controller.cpp",
              "node/dilithion-node.cpp", "node/dilv-node.cpp"]
# (4)(5)(13) height fields: file -> set of functions that may name them
#            (None = the class-scope declaration); chainparams.cpp: assignments only
HEIGHT_FIELDS = {
    "dfmpOverflowFixActivationHeight": {
        "dfmp/dfmp.cpp": {"DfmpSaturatingMathActive"},
        "core/chainparams.h": {None, "ValidateActivationHeights"},
    },
    "v460ActivationHeight": {
        "consensus/activation.h": {"V460RulesState", "V460RulesStateAtSeam", "CoinbaseMaturityForCoin"},
        "core/chainparams.h": {None, "ValidateActivationHeights"},
    },
    "nBitsConnectInvariantHeight": {
        "core/chainparams.h": {None, "ValidateActivationHeights", "NBitsConnectEqualityInForce"},
    },
}
HEIGHT_ASSIGN_FILE = "core/chainparams.cpp"
REMOVED_NAMES = ["V460RulesApplyAtSeam"]      # P5
G7_CALLERS = {("consensus/chain.cpp", CONNECT_TIP),
              ("node/ibd_coordinator.cpp", "CIbdCoordinator::DefaultVerifyBackingBlock")}

# (6) both node mains refuse to start on an inconsistent set
MAINS = ["node/dilithion-node.cpp", "node/dilv-node.cpp"]
# (7) unchecked builders: name -> {file: checked wrapper that must hold the one call}
P1_BUILDERS = {
    "BuildMiningTemplateUnchecked": {"node/dilithion-node.cpp": "BuildMiningTemplate",
                                     "node/dilv-node.cpp": "BuildMiningTemplate"},
    "CreateBlockTemplateUnchecked": {"miner/controller.cpp": "CMiningController::CreateBlockTemplate"},
}
P1_DECL_FILES = {"BuildMiningTemplateUnchecked": {"node/dilithion-node.cpp", "node/dilv-node.cpp"},
                 "CreateBlockTemplateUnchecked": {"miner/controller.cpp", "miner/controller.h"}}
SELF_CHECK_FILE = "miner/controller.cpp"
# (9)
VDF_MINER = "miner/vdf_miner.cpp"
STAMP_DECL = "const std::optional<uint32_t> stampTime = VDFMinerStampTime(GetTime(), havePrevTime, prevTime, minGap);"
# Fold round 4: a round-drop arm waits, offline, for a positive time before `continue`.
DROP_WAIT = re.compile(r"\{\s*EpochOfflineScope\s+[A-Za-z_]\w*\s*\(\s*&\s*g_chainstate\s*\)\s*;\s*"
                       r"m_epochCV\s*\.\s*wait_for\s*\(\s*[A-Za-z_]\w*\s*,\s*std\s*::\s*chrono\s*::\s*seconds"
                       r"\s*\(\s*[1-9][0-9]*\s*\)\s*,")

# (10) the seam's positive inventory (whitespace-free comparison)
INV_STATE = "const V460RuleState v460 = V460RulesState(Dilithion::g_chainParams, nHeight);"
INV_APPLY = "const bool v460Apply = V460RulesMayApply(v460);"
INV_GATED_REJECT_BODY = ("error = why; if (v460 == V460RuleState::UNKNOWN && pfStateUnavailable) "
                         "{ *pfStateUnavailable = true; } return false;")
INV_TX_LOOP = "size_t txIdx = 0; txIdx < txs.size(); ++txIdx"
INV_VIN_LOOP = "size_t i = 0; i < tx->vin.size(); ++i"
INV_G1 = "v460Apply && !TxRules::IsValidTxVersion(tx->nVersion)"
INV_G11_ID = "v460Apply && IsUndoRangeTxid(txid)"
INV_G11_IN = "v460Apply && IsUndoRangeOutpoint(txin.prevout)"
# the log-only counting branches (below the height): predicate calls the gate census accepts by exact line
G11_COUNT_LINES = ["if (v460 == V460RuleState::INACTIVE && IsUndoRangeTxid(txid)) {",
                   "if (v460 == V460RuleState::INACTIVE && IsUndoRangeOutpoint(txin.prevout)) {"]
INV_G11_LOG = "if (g11Inputs + g11Ids >= 1) {"
INV_G10 = "v460Apply && !TxRules::HeightLockTimeSatisfied(*tx, static_cast<uint32_t>(nHeight))"
INV_G23 = "v460Apply && TxRules::RelativeLockApplies(tx->nVersion, txin.nSequence)"
INV_G2 = "TxRules::IsTimeBasedRelativeLock(tx->nVersion, txin.nSequence)"
INV_G3 = "!TxRules::RelativeBlockLockSatisfied(static_cast<uint32_t>(nHeight), spentHeight, req)"
INV_G5_ACTIVE = "v460 == V460RuleState::ACTIVE"
INV_G5_UNKNOWN = "v460 == V460RuleState::UNKNOWN"
INV_G5_FULL = "!blockValidator.CheckCoinbase(*txs[0], static_cast<uint32_t>(nHeight), totalFees, cbErr)"
INV_G5_CAP = "!CheckCoinbaseValueCap(*txs[0], nHeight, totalFees, error)"

# every file a check depends on; a missing one is COULD NOT RUN (14)
REQUIRED_FILES = sorted(set(
    ["consensus/connect_checks.cpp", "consensus/connect_checks.h", "consensus/chain.cpp",
     "consensus/activation.h", "consensus/pow.cpp", "dfmp/dfmp.cpp", "core/chainparams.cpp",
     "core/chainparams.h", "node/ibd_coordinator.cpp", VDF_MINER, SELF_CHECK_FILE]
    + MAINS + F1_FILES + list(POLICY_SITES)))

# identifiers whose presence makes a file RELEVANT (fully lexed and parsed)
TRACKED = PREDICATES + [
    "V460", "v460", "ConnectBlockChecks", TEST_ONLY_HEADER, "ApplyBlock", "DfmpSaturatingMathActive",
    "ValidateActivationHeights", "BuildMiningTemplateUnchecked", "CreateBlockTemplateUnchecked",
    "BuildSelfCheckedTemplate", "SetTemplateProvider", "NBitsConnectEqualityInForce",
    "dfmpOverflowFixActivationHeight", "nBitsConnectInvariantHeight", "VDFMinerStampTime",
    CHAIN_BELT_BEGIN, CHAIN_BELT_END] + REMOVED_NAMES
TRACKED_RE = re.compile("|".join(re.escape(t) for t in TRACKED))
SOURCE_EXT = (".cpp", ".h", ".hpp", ".hh", ".cc", ".cxx", ".c", ".inc", ".ipp", ".tpp")

FUNC, SCOPE, BLOCK = "func", "scope", "block"


class Refuse(Exception):
    """The lexer / bracket matcher cannot vouch for this file."""


def nz(s):
    return re.sub(r"\s+", "", s)


def _is_ident(ch):
    return ch.isalnum() or ch == "_"


# --------------------------------------------------------------------------
# lexing: translation phase 2 (splices), comments, literals, #if 0
# --------------------------------------------------------------------------
_SPLICE = re.compile(r"\\[ \t]*\n")


def splice(raw):
    """Join backslash-newline splices (C++ phase 2), keeping the line count."""
    text = raw.replace("\r\n", "\n").replace("\r", "\n")
    if not _SPLICE.search(text):
        return text
    out, buf, extra = [], "", 0
    lines = text.split("\n")
    for i, line in enumerate(lines):
        m = re.search(r"\\[ \t]*$", line)
        if m and i < len(lines) - 1:
            buf += line[:m.start()]
            extra += 1
            continue
        out.append(buf + line)
        out.extend([""] * extra)
        buf, extra = "", 0
    return "\n".join(out)


_LEX = re.compile(r"//|/\*|\"|'")
_RAW_PREFIX = ("R", "u8R", "uR", "UR", "LR")
_RAW_OPEN = re.compile(r'"([^()\\\s"]{0,16})\(')
_DIAGNOSTIC_LINE = re.compile(r"(?m)^([ \t]*#[ \t]*(?:error|warning)\b)(.*)$")


def _blank(s):
    return re.sub(r"[^\n]", " ", s)


def _line_of(text, pos):
    return text.count("\n", 0, pos) + 1


def _ident_before(text, j):
    k = j
    while k > 0 and _is_ident(text[k - 1]):
        k -= 1
    return text[k:j]


def _is_digit_separator(text, j):
    # a ' inside a pp-number (a token that starts with a digit) is a C++14
    # digit separator, not a char literal: 5'000, 0x1F'FF. u8'a' / L'a' are
    # literals (their token starts with a letter).
    k = j
    while k > 0 and (_is_ident(text[k - 1]) or text[k - 1] in ".'"):
        k -= 1
    tok = text[k:j]
    return bool(tok) and (tok[0].isdigit() or (tok[0] == "." and len(tok) > 1 and tok[1].isdigit()))


def lex(text):
    """-> (code, keep): comments blanked in both; literal CONTENTS also blanked
    in `code` (quotes kept). Raises Refuse on anything it cannot tokenise."""
    if "??/" in text:
        raise Refuse("trigraph introducer ??/ (line %d)" % _line_of(text, text.find("??/")))
    text = _DIAGNOSTIC_LINE.sub(lambda m: m.group(1) + " " * len(m.group(2)), text)
    code, keep = [], []
    i, n = 0, len(text)
    while i < n:
        m = _LEX.search(text, i)
        if not m:
            code.append(text[i:])
            keep.append(text[i:])
            break
        j, tok = m.start(), m.group()
        code.append(text[i:j])
        keep.append(text[i:j])
        if tok == "//":
            k = text.find("\n", j)
            k = n if k < 0 else k
            code.append(" " * (k - j))
            keep.append(" " * (k - j))
            i = k
        elif tok == "/*":
            k = text.find("*/", j + 2)
            if k < 0:
                raise Refuse("unterminated block comment (line %d)" % _line_of(text, j))
            b = _blank(text[j:k + 2])
            code.append(b)
            keep.append(b)
            i = k + 2
        elif tok == "'" and _is_digit_separator(text, j):
            code.append("'")
            keep.append("'")
            i = j + 1
        elif tok == '"' and _ident_before(text, j) in _RAW_PREFIX:
            m2 = _RAW_OPEN.match(text, j)
            if not m2:
                raise Refuse("malformed raw string literal (line %d)" % _line_of(text, j))
            close = ")" + m2.group(1) + '"'
            k = text.find(close, m2.end())
            if k < 0:
                raise Refuse("unterminated raw string literal (line %d)" % _line_of(text, j))
            stop = k + len(close)
            code.append('"' + _blank(text[j + 1:stop - 1]) + '"')
            keep.append(text[j:stop])
            i = stop
        else:
            k = j + 1
            while True:
                if k >= n or text[k] == "\n":
                    raise Refuse("unterminated %s literal (line %d)"
                                 % ("string" if tok == '"' else "char", _line_of(text, j)))
                if text[k] == "\\":
                    k += 2
                    continue
                if text[k] == tok:
                    break
                k += 1
            code.append(tok + " " * (k - j - 1) + tok)
            keep.append(text[j:k + 1])
            i = k + 1
    return "".join(code), "".join(keep)


_PP = re.compile(r"^[ \t]*#[ \t]*(if|ifdef|ifndef|elif|else|endif)\b(.*)$")


def blank_dead(code, keep):
    """Blank `#if 0` / `#if false` branches (to their #else/#elif/#endif)."""
    cl, kl = code.split("\n"), keep.split("\n")
    stack = []
    for idx, line in enumerate(cl):
        dead = any(s != "live" for s in stack)
        m = _PP.match(line)
        if m:
            d, rest = m.group(1), nz(m.group(2))
            if d in ("if", "ifdef", "ifndef"):
                if dead:
                    stack.append("nested")
                else:
                    stack.append("dead" if d == "if" and rest in ("0", "false", "(0)") else "live")
            elif d in ("elif", "else"):
                if not stack:
                    raise Refuse("#%s without #if (line %d)" % (d, idx + 1))
                if stack[-1] == "dead":
                    stack[-1] = "live"
            else:
                if not stack:
                    raise Refuse("#endif without #if (line %d)" % (idx + 1))
                stack.pop()
        if dead:
            cl[idx] = " " * len(cl[idx])
            kl[idx] = " " * len(kl[idx])
    if stack:
        raise Refuse("unterminated #if")
    return "\n".join(cl), "\n".join(kl)


# --------------------------------------------------------------------------
# structure over the lexed code
# --------------------------------------------------------------------------
class Stmt(object):
    __slots__ = ("kw", "kw_pos", "co", "cc", "cond", "t0", "t1", "braced", "e0", "e1", "ebraced")


_PAIR = {")": "(", "]": "[", "}": "{"}
_LAMBDA_TAIL = re.compile(r"\s*(?:(?:mutable|constexpr|consteval|noexcept|static)\b\s*)*"
                          r"(?:->\s*[\w\s:<>,*&]+?)?\s*\{")


class Src(object):
    def __init__(self, rel, raw):
        self.rel = rel
        code, keep = lex(splice(raw))
        self.code, self.keep = blank_dead(code, keep)
        self.nl = [m.start() for m in re.finditer("\n", self.code)]
        self._brackets()
        self._kind = {}
        self._lambdas = None
        self._stmts = None

    # ---- basics
    def line(self, pos):
        return bisect.bisect_left(self.nl, pos) + 1

    def _brackets(self):
        code = self.code
        self.match, self.parent, self.opens = {}, {}, []
        stack = []
        for m in re.finditer(r"[()\[\]{}]", code):
            c, p = m.group(), m.start()
            if c in "([{":
                self.parent[p] = stack[-1] if stack else None
                stack.append(p)
                self.opens.append(p)
            else:
                if not stack or code[stack[-1]] != _PAIR[c]:
                    raise Refuse("unbalanced '%s' at line %d" % (c, self.line(p)))
                o = stack.pop()
                self.match[o], self.match[p] = p, o
        if stack:
            raise Refuse("unclosed '%s' at line %d" % (code[stack[-1]], self.line(stack[-1])))

    def container(self, pos):
        i = bisect.bisect_left(self.opens, pos) - 1
        if i < 0:
            return None
        o = self.opens[i]
        while o is not None and self.match[o] < pos:
            o = self.parent[o]
        return o

    def skip_ws(self, i):
        n = len(self.code)
        while i < n and self.code[i].isspace():
            i += 1
        return i

    def skip_ws_back(self, i):
        while i >= 0 and self.code[i].isspace():
            i -= 1
        return i

    def word_before(self, i):
        j = self.skip_ws_back(i - 1)
        k = j
        while k >= 0 and _is_ident(self.code[k]):
            k -= 1
        return self.code[k + 1:j + 1], k + 1

    # ---- braces: SCOPE (namespace/class/extern), FUNC (a body at scope level), BLOCK
    def header(self, b):
        code, i = self.code, b - 1
        while i >= 0:
            c = code[i]
            if c in ";{}":
                break
            if c in ")]":
                i = self.match[i] - 1
                continue
            if c in "([":
                break
            i -= 1
        h = code[i + 1:b]
        return "\n".join(l for l in h.split("\n") if not l.lstrip().startswith("#"))

    def kind(self, b):
        if b in self._kind:
            return self._kind[b]
        p = self.parent[b]
        while p is not None and self.code[p] != "{":
            p = self.parent[p]
        if p is not None and self.kind(p) != SCOPE:
            k = BLOCK
        else:
            h = self.header(b).strip()
            hn = re.sub(r"^template\s*<[^{};]*?>\s*", "", h)
            if re.match(r"(inline\s+)?namespace\b", hn) or re.match(r'extern\s*"', hn):
                k = SCOPE
            elif re.search(r"\)\s*(const|override|final|noexcept|volatile|mutable|&&|&|\s)*$", h):
                k = FUNC
            elif re.match(r"(typedef\s+)?(class|struct|union|enum)\b", hn):
                k = SCOPE
            elif "(" in h:
                k = FUNC
            else:
                k = BLOCK      # a scope-level initializer
        self._kind[b] = k
        return k

    @staticmethod
    def func_name(header):
        depth = 0
        for i, c in enumerate(header):
            if c in "([":
                if c == "(" and depth == 0:
                    m = re.search(r"([A-Za-z_~][\w:~]*)\s*$", header[:i])
                    return m.group(1).lstrip(":") if m else "<anon>"
                depth += 1
            elif c in ")]":
                depth -= 1
        return "<anon>"

    def func_brace(self, pos):
        """The outermost FUNC brace enclosing pos, or None."""
        o, found = self.container(pos), None
        while o is not None:
            if self.code[o] == "{" and self.kind(o) == FUNC:
                found = o
            o = self.parent[o]
        return found

    def func_of(self, pos):
        b = self.func_brace(pos)
        return None if b is None else self.func_name(self.header(b))

    def is_decl(self, pos):
        """True when the name at pos is declared/defined at namespace or class
        scope (not a call, not an initializer)."""
        c = self.container(pos)
        if c is not None and not (self.code[c] == "{" and self.kind(c) == SCOPE):
            return False
        i = pos - 1
        while i >= 0 and self.code[i] not in ";{}":
            if self.code[i] in ")]":
                i = self.match[i] - 1
                continue
            if self.code[i] == "=":
                return False
            i -= 1
        return True

    def body_after_params(self, name_end):
        """Given the end of a declared name, the body brace of its definition or None."""
        j = self.skip_ws(name_end)
        if j >= len(self.code) or self.code[j] != "(":
            return None
        k = self.match[j] + 1
        m = re.compile(r"\s*(?:(?:const|override|final|noexcept|volatile)\b\s*)*\{").match(self.code, k)
        return m.end() - 1 if m else None

    # ---- lambdas: body brace -> '[' position
    def lambdas(self):
        if self._lambdas is not None:
            return self._lambdas
        code, out = self.code, {}
        for o in self.opens:
            if code[o] != "[" or code[o + 1:o + 2] == "[":
                continue
            j = self.skip_ws_back(o - 1)
            prev = code[j] if j >= 0 else ""
            w, _ = self.word_before(o)
            if prev == "[" or not (prev == "" or prev in "(,={};:!&|?" or w in ("return", "co_return")):
                continue
            k = self.skip_ws(self.match[o] + 1)
            if k < len(code) and code[k] == "(":
                k = self.match[k] + 1
            m = _LAMBDA_TAIL.match(code, k)
            if m:
                out[m.end() - 1] = o
        self._lambdas = out
        return out

    # ---- if / for / while / switch statements
    def stmt_end(self, k):
        code, n, i = self.code, len(self.code), k
        while i < n:
            c = code[i]
            if c in "([{":
                i = self.match[i] + 1
                continue
            if c == ";":
                return i
            if c in ")]}":
                return i - 1
            i += 1
        return n - 1

    def stmts(self):
        if self._stmts is not None:
            return self._stmts
        code, out = self.code, []
        for m in re.finditer(r"(?<![A-Za-z0-9_])(if|for|while|switch)(?![A-Za-z0-9_])", code):
            j = self.skip_ws(m.end())
            if m.group(1) == "if" and code.startswith("constexpr", j):
                j = self.skip_ws(j + 9)
            if j >= len(code) or code[j] != "(":
                continue
            s = Stmt()
            s.kw, s.kw_pos, s.co, s.cc = m.group(1), m.start(), j, self.match[j]
            s.cond = code[j + 1:s.cc]
            k = self.skip_ws(s.cc + 1)
            if k < len(code) and code[k] == "{":
                s.t0, s.t1, s.braced = k, self.match[k], True
            else:
                s.t0, s.t1, s.braced = k, self.stmt_end(k), False
            s.e0 = s.e1 = None
            s.ebraced = False
            e = self.skip_ws(s.t1 + 1)
            if s.kw == "if" and code.startswith("else", e) and not _is_ident(code[e + 4:e + 5] or " "):
                f = self.skip_ws(e + 4)
                if f < len(code) and code[f] == "{":
                    s.e0, s.e1, s.ebraced = f, self.match[f], True
                else:
                    s.e0, s.e1 = f, self.stmt_end(f)
            out.append(s)
        self._stmts = out
        return out

    def stmt_at_paren(self, o):
        for s in self.stmts():
            if s.co == o:
                return s
        return None

    def if_paren(self, o):
        """True when the '(' at o is an if's controlling condition."""
        w, ws = self.word_before(o)
        if w == "constexpr":
            w, _ = self.word_before(ws)
        return w == "if"

    def brace_intro(self, b):
        """What opened brace b: an if's condition paren (int), 'through'
        (a block/loop/else/init that neither gates nor ends the walk), or
        'stop' (function / lambda body / anything not modelled)."""
        if b in self.lambdas():
            return "stop"
        code = self.code
        j = self.skip_ws_back(b - 1)
        if j < 0:
            return "stop"
        c = code[j]
        if c == ")":
            o = self.match[j]
            if self.if_paren(o):
                return o
            w, _ = self.word_before(o)
            return "through" if w in ("for", "while", "switch", "catch") else "stop"
        w, _ = self.word_before(j + 1)
        if w in ("else", "do", "try", "return"):
            return "through"
        if c in ";{}:=,(":
            return "through"
        return "stop"


# --------------------------------------------------------------------------
# gates
# --------------------------------------------------------------------------
_RANK = {None: 0, "UNKNOWN": 1, "ACTIVE": 2}


def _stronger(a, b):
    return a if _RANK[a] >= _RANK[b] else b


def split_top(s, sep):
    """(start, end) spans of s split on sep at bracket depth 0."""
    parts, depth, start, i = [], 0, 0, 0
    while i < len(s):
        c = s[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif depth == 0 and s.startswith(sep, i):
            parts.append((start, i))
            i += len(sep)
            start = i
            continue
        i += 1
    parts.append((start, len(s)))
    return parts


def _has_top(s, ch):
    depth = 0
    for c in s:
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif depth == 0 and c == ch:
            return True
    return False


def whole_call(t, name):
    """If whitespace-free t is exactly name(ARGS) -> ARGS, else None."""
    if not t.startswith(name + "(") or not t.endswith(")"):
        return None
    depth = 0
    for i in range(len(name), len(t)):
        if t[i] in "([{":
            depth += 1
        elif t[i] in ")]}":
            depth -= 1
            if depth == 0 and i != len(t) - 1:
                return None
    return t[len(name) + 1:-1]


def strip_parens(t):
    while t.startswith("(") and whole_call(t, "") is not None:
        t = t[1:-1]
    return t


class Gates(object):
    def __init__(self, f):
        self.f = f

    def _binding(self, name, pos, decl_re, rhs_ok):
        f = self.f
        fb = f.func_brace(pos)
        if fb is None:
            return False
        base, body = fb, f.code[fb:f.match[fb] + 1]
        n = re.escape(name)
        decls = list(re.finditer(decl_re % n, body))
        if len(decls) != 1 or base + decls[0].start() > pos:
            return False
        semi = body.find(";", decls[0].end())
        if semi < 0 or not rhs_ok(nz(body[decls[0].end():semi]), base + decls[0].start()):
            return False
        if len(re.findall(r"(?<![A-Za-z0-9_.>])%s\s*=(?!=)" % n, body)) != 1:
            return False
        if len(re.findall(r"(?<![A-Za-z0-9_])(?:bool|auto|int|V460RuleState)\s*[*&]*\s*%s(?![A-Za-z0-9_])" % n,
                          body)) != 1:
            return False
        return not re.search(r"(?<![A-Za-z0-9_])%s(?![A-Za-z0-9_])" % n, f.header(fb))

    def state_expr(self, t, pos):
        if re.fullmatch(r"[A-Za-z_]\w*", t):
            return self._binding(t, pos, r"\bconst\s+V460RuleState\s+%s\s*=\s*",
                                 lambda rhs, p: (whole_call(rhs, "V460RulesState") is not None or
                                                 whole_call(rhs, "V460RulesStateAtSeam") is not None))
        return whole_call(t, "V460RulesState") is not None or whole_call(t, "V460RulesStateAtSeam") is not None

    def bool_gate(self, name, pos):
        def rhs_ok(rhs, p):
            if whole_call(rhs, "V460RulesActive") is not None:
                return True
            arg = whole_call(rhs, "V460RulesMayApply")
            return arg is not None and self.state_expr(arg, p)
        return self._binding(name, pos, r"\bconst\s+bool\s+%s\s*=\s*", rhs_ok)

    def expr(self, text, pos):
        t = strip_parens(nz(text))
        if re.fullmatch(r"[A-Za-z_]\w*", t):
            return "ACTIVE" if self.bool_gate(t, pos) else None
        if whole_call(t, "V460RulesActive") is not None:
            return "ACTIVE"
        arg = whole_call(t, "V460RulesMayApply")
        if arg is not None:
            return "ACTIVE" if self.state_expr(arg, pos) else None
        for st in ("ACTIVE", "UNKNOWN"):
            lit = "V460RuleState::" + st
            parts = t.split("==")
            if len(parts) == 2 and lit in parts:
                other = parts[0] if parts[1] == lit else parts[1]
                if other != lit and self.state_expr(other, pos):
                    return st
        return None

    def cond(self, o, call_pos):
        """Gate strength of the if-condition whose '(' is at o. call_pos (or
        None) is the dominated call's position when it lies in the condition."""
        f = self.f
        cc = f.match[o]
        _, kw_start = f.word_before(o)
        if f.word_before(o)[0] == "constexpr":
            _, kw_start = f.word_before(kw_start)
        end = cc if call_pos is None else max(cc, call_pos)
        if re.search(r"\n[ \t]*#", f.code[kw_start:end]):
            return None
        cond = f.code[o + 1:cc]
        if _has_top(cond, "?") or len(split_top(cond, "||")) > 1:
            return None
        if call_pos is not None:
            # The call is IN the condition: the gate dominates the predicate's
            # effect only when the then-branch is the rejection and nothing
            # else consumes the result. An else-branch, or a then-branch that
            # accepts (`return true`) or falls through, runs when the gate is
            # OFF -- e.g. `if (g && P(x)) { return true; } return false;`.
            s = f.stmt_at_paren(o)
            if s is None or s.e0 is not None:
                return None
            st = (top_statements(f.code[s.t0 + 1:s.t1]) if s.braced
                  else [nz(f.code[s.t0:s.t1 + 1]).rstrip(";")])
            if not st or not st[-1].startswith("return") or st[-1] == "returntrue":
                return None
        best = None
        for a, b in split_top(cond, "&&"):
            if call_pos is not None and o + 1 + a <= call_pos < o + 1 + b:
                continue
            best = _stronger(best, self.expr(cond[a:b], o))
        return best

    def dominating(self, pos):
        """'ACTIVE', 'UNKNOWN' or None: the strongest gate that dominates pos."""
        f, found = self.f, None
        o = f.container(pos)
        while o is not None:
            c = f.code[o]
            if c == "(":
                if f.if_paren(o):
                    found = _stronger(found, self.cond(o, pos))
            elif c == "{":
                intro = f.brace_intro(o)
                if intro == "stop":
                    break
                if intro != "through":
                    found = _stronger(found, self.cond(intro, None))
            o = f.parent[o]
        return found


# --------------------------------------------------------------------------
# the census
# --------------------------------------------------------------------------
def _read(path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def walk(src_root, fatal):
    def onerror(err):
        fatal.append("os.walk: %s" % err)
    for dirpath, dirnames, files in os.walk(src_root, onerror=onerror):
        rel_dir = os.path.relpath(dirpath, src_root).replace(chr(92), "/")
        for dn in dirnames:
            if os.path.islink(os.path.join(dirpath, dn)):
                fatal.append("%s: symlinked directory would be skipped" % (dn if rel_dir == "." else rel_dir + "/" + dn))
        if rel_dir == "test" or rel_dir.startswith("test/"):
            continue
        for fn in sorted(files):
            if not fn.endswith(SOURCE_EXT):
                continue
            rel = fn if rel_dir == "." else rel_dir + "/" + fn
            try:
                yield rel, _read(os.path.join(dirpath, fn))
            except (OSError, UnicodeError) as e:
                fatal.append("%s: cannot read (%s)" % (rel, e))


def names_in(f, name):
    """(position, is_call) of every code occurrence of identifier `name`."""
    out = []
    for m in re.finditer(r"(?<![A-Za-z0-9_])%s(?![A-Za-z0-9_])" % re.escape(name), f.code):
        j = f.skip_ws(m.end())
        out.append((m.start(), j < len(f.code) and f.code[j] == "("))
    return out


def find_if(f, cond, lo, hi, kw="if"):
    want = nz(cond)
    return [s for s in f.stmts() if s.kw == kw and lo < s.kw_pos < hi and nz(s.cond) == want]


def body_nz(f, s, els=False):
    a, b = (s.e0, s.e1) if els else (s.t0, s.t1)
    return nz(f.code[a + 1:b])


def top_statements(text):
    return [nz(text[a:b]) for a, b in split_top(text, ";") if nz(text[a:b])]


def inventory(f, P):
    """(10) the gated seam, ConnectBlockChecks. Returns the accepted UNKNOWN spans."""
    rel, code = f.rel, f.code
    defs = [p for p, call in names_in(f, "ConnectBlockChecks") if call and f.is_decl(p)]
    bodies = [b for b in (f.body_after_params(p + len("ConnectBlockChecks")) for p in defs) if b is not None]
    if len(bodies) != 1:
        P.append("%s: expected exactly one ConnectBlockChecks definition body (found %d) -- "
                 "the gated seam cannot be inventoried" % (rel, len(bodies)))
        return []
    B, E = bodies[0], f.match[bodies[0]]
    body = nz(code[B:E])
    for what, txt in (("gate state", INV_STATE), ("gate bool", INV_APPLY)):
        if body.count(nz(txt)) != 1:
            P.append("%s: inventory: the %s `%s` must appear exactly once in ConnectBlockChecks"
                     % (rel, what, txt))
    gr = [m.start() for m in re.finditer(r"\bauto\s+GatedReject\s*=\s*\[", code[B:E])]
    lam = {v: k for k, v in f.lambdas().items()}
    ok = False
    if len(gr) == 1 and len(re.findall(r"\bGatedReject\s*=", code[B:E])) == 1:
        lb = lam.get(code.index("[", B + gr[0]))
        ok = lb is not None and nz(code[lb + 1:f.match[lb]]) == nz(INV_GATED_REJECT_BODY)
    if not ok:
        P.append("%s: inventory: GatedReject must be declared once in ConnectBlockChecks with body "
                 "`%s` (UNKNOWN sets *pfStateUnavailable, every gated reject returns false)"
                 % (rel, INV_GATED_REJECT_BODY))

    def one(label, cond, lo, hi, kw="if"):
        found = find_if(f, cond, lo, hi, kw)
        if len(found) != 1 or not found[0].braced:
            P.append("%s: inventory %s: expected exactly one braced `%s (%s) {` in its place in "
                     "ConnectBlockChecks (found %d) -- a deleted or reworded gated check"
                     % (rel, label, kw, cond, len(found)))
            return None
        return found[0]

    def rejects(label, s, how):
        if s is None:
            return
        b = body_nz(f, s)
        good = b.startswith("returnGatedReject(") if how == "gated" else b.endswith("returnfalse;")
        if not good:
            P.append("%s:%d: inventory %s: the branch must %s" % (
                rel, f.line(s.kw_pos), label,
                "`return GatedReject(...)` (never a hard verdict)" if how == "gated" else "end `return false;`"))

    loop = one("per-tx loop", INV_TX_LOOP, B, E, kw="for")
    if loop is None:
        return []
    notcb = one("non-coinbase branch", "!isCoinbase", loop.t0, loop.t1)
    g1 = one("G1", INV_G1, loop.t0, loop.t1)
    if g1 is not None and notcb is not None and notcb.t0 < g1.kw_pos < notcb.t1:
        P.append("%s:%d: inventory G1: must apply to every transaction (outside `if (!isCoinbase)`)"
                 % (rel, f.line(g1.kw_pos)))
    rejects("G1", g1, "gated")
    g11 = one("G11 id", INV_G11_ID, loop.t0, loop.t1)
    if g11 is not None and notcb is not None and notcb.t0 < g11.kw_pos < notcb.t1:
        P.append("%s:%d: inventory G11: the id test must apply to every transaction (outside `if (!isCoinbase)`)"
                 % (rel, f.line(g11.kw_pos)))
    rejects("G11 id", g11, "gated")
    for what, txt in (("G11 log site", INV_G11_LOG), ("G11 id counter", "++g11Ids;"),
                      ("G11 input counter", "++g11Inputs;")):
        if body.count(nz(txt)) != 1:
            P.append("%s: inventory: the %s `%s` must appear exactly once in ConnectBlockChecks" % (rel, what, txt))
    if notcb is not None:
        rejects("G10", one("G10", INV_G10, notcb.t0, notcb.t1), "gated")
        vin = one("per-input loop", INV_VIN_LOOP, notcb.t0, notcb.t1, kw="for")
        if vin is not None:
            rejects("G11 input", one("G11 input", INV_G11_IN, vin.t0, vin.t1), "gated")
            g23 = one("G2/G3 gate", INV_G23, vin.t0, vin.t1)
            if g23 is not None:
                rejects("G2", one("G2", INV_G2, g23.t0, g23.t1), "gated")
                rejects("G3", one("G3", INV_G3, g23.t0, g23.t1), "gated")
    spans = []
    act = one("G5 ACTIVE", INV_G5_ACTIVE, loop.t1, E)
    if act is not None:
        rejects("G5 full check", one("G5 full check", INV_G5_FULL, act.t0, act.t1), "verdict")
        if not act.ebraced:
            P.append("%s:%d: inventory G5: `if (v460 == V460RuleState::ACTIVE)` must have a braced else "
                     "(v4.5.2's value cap below activation)" % (rel, f.line(act.kw_pos)))
        else:
            cap = one("G5 value cap", INV_G5_CAP, act.e0, act.e1)
            if cap is not None and body_nz(f, cap) != "returnfalse;":
                P.append("%s:%d: inventory G5 value cap: the branch must be `return false;`"
                         % (rel, f.line(cap.kw_pos)))
            unk = one("G5 UNKNOWN", INV_G5_UNKNOWN, act.e0, act.e1)
            if unk is not None:
                if cap is not None and not cap.kw_pos < unk.kw_pos:
                    P.append("%s:%d: inventory G5: the value cap must run before the UNKNOWN full check"
                             % (rel, f.line(unk.kw_pos)))
                full = one("G5 UNKNOWN full check", INV_G5_FULL, unk.t0, unk.t1)
                rejects("G5 UNKNOWN full check", full, "gated")
                spans.append((unk.t0, unk.t1))
    return spans


def check_calls_p7(f, P, seen):
    """(3)(12) ConnectBlockChecks declarations and calls in one file."""
    rel, code = f.rel, f.code
    decls = 0
    for p, call in names_in(f, "ConnectBlockChecks"):
        n = f.line(p)
        if not call:
            P.append("%s:%d: ConnectBlockChecks named but not called (pointer / alias)" % (rel, n))
            continue
        o = f.skip_ws(p + len("ConnectBlockChecks"))
        args = [nz(code[o + 1 + a:o + 1 + b]) for a, b in split_top(code[o + 1:f.match[o]], ",")]
        if f.is_decl(p):
            decls += 1
            if rel not in CBC_DECL_FILES:
                P.append("%s:%d: ConnectBlockChecks declared outside consensus/connect_checks.{h,cpp} "
                         "(a second overload bypasses the tri-state, P7)" % (rel, n))
            elif not (len(args) == 7 and args[2] == "intnHeight" and args[5] == "bool*pfStateUnavailable"):
                P.append("%s:%d: ConnectBlockChecks must take 7 parameters, the third `int nHeight` and the "
                         "sixth `bool* pfStateUnavailable` with NO default (P7); got %r" % (rel, n, args))
            continue
        fn = f.func_of(p)
        height = args[2] if len(args) >= 3 else "?"
        c = f.container(p)
        s = f.stmt_at_paren(c) if c is not None and f.if_paren(c) else None
        cond = nz(s.cond) if s is not None else ""
        call_txt = nz(code[p:f.match[o] + 1])
        negated = cond == "!" + call_txt
        key = next((k for k in CBC_CALLERS if k[0] == rel and k[1] == fn and k[2] == height), None)
        if key is None:
            P.append("%s:%d: unexpected ConnectBlockChecks call in %s (height argument %r); every connect "
                     "path must reach the gate through %s at pindex->nHeight" % (rel, n, fn, height, CONNECT_TIP))
            continue
        if cond not in (call_txt, "!" + call_txt) or negated != key[3]:
            P.append("%s:%d: ConnectBlockChecks in %s must be the whole condition of `if (%sConnectBlockChecks(...))`"
                     % (rel, n, fn, "!" if key[3] else ""))
        if len(args) not in (6, 7) or not re.fullmatch(r"&[A-Za-z_]\w*", args[5] if len(args) >= 6 else ""):
            P.append("%s:%d: ConnectBlockChecks call must pass `&flag` as its sixth argument (P7 tri-state); "
                     "got %r" % (rel, n, args[5] if len(args) >= 6 else "<missing>"))
        else:
            flag = args[5][1:]
            fb = f.func_brace(p)
            fbody = code[fb:p]
            after = code[f.match[o] + 1:f.match[fb]]
            if not re.search(r"\bbool\s+%s\s*=\s*false\s*;" % flag, fbody):
                P.append("%s:%d: the state-unavailable flag %s must be a local `bool %s = false;` (P7)"
                         % (rel, n, flag, flag))
            if not re.search(r"(?<![A-Za-z0-9_])%s(?![A-Za-z0-9_])" % flag, after):
                P.append("%s:%d: the state-unavailable flag %s is never read after the call (P7)" % (rel, n, flag))
        seen.setdefault(key, []).append(p)
    if rel in CBC_DECL_FILES and decls != CBC_DECL_FILES[rel]:
        P.append("%s: expected %d ConnectBlockChecks declaration(s)/definition(s), found %d"
                 % (rel, CBC_DECL_FILES[rel], decls))


def check_startup(f, P):
    """(6) P4 startup refusal."""
    rel, code = f.rel, f.code
    occ = names_in(f, "ValidateActivationHeights")
    if len(occ) != 1 or not occ[0][1]:
        P.append("%s: no startup refusal on ValidateActivationHeights failure: expected exactly one call "
                 "(found %d occurrence(s))" % (rel, len(occ)))
        return
    p = occ[0][0]
    n = f.line(p)
    c = f.container(p)
    if f.func_of(p) != "main" or c is None or not f.if_paren(c):
        P.append("%s:%d: no startup refusal on ValidateActivationHeights failure: the result must be the "
                 "controlling condition of an `if` in main()" % (rel, n))
        return
    s = f.stmt_at_paren(c)
    cond = code[c + 1:f.match[c]]
    disj = split_top(cond, "||")
    ok = not _has_top(cond, "?") and len(split_top(cond, "&&")) == 1 and s is not None and s.braced
    call_obj, null_guarded = None, False
    for a, b in disj:
        t = strip_parens(nz(cond[a:b]))
        if c + 1 + a <= p < c + 1 + b:
            mcall = re.fullmatch(r"!([A-Za-z_][\w:]*)(?:->|\.)ValidateActivationHeights\([A-Za-z_]\w*\)", t)
            call_obj = mcall.group(1) if mcall else None
            ok = ok and bool(mcall)
        else:
            ok = ok and bool(re.fullmatch(r"[A-Za-z_][\w:]*==nullptr|nullptr==[A-Za-z_][\w:]*|![A-Za-z_][\w:]*", t))
    # L5 R3 (INFO): a NULL params pointer must REFUSE, not be dereferenced, so one
    # disjunct must test the very object the call goes through for == nullptr.
    # L5 R4 (LOW b): the null test must DOMINATE the dereference. `||` short-circuits
    # left to right, so the null disjunct has to come BEFORE the disjunct holding the
    # call; `!p->ValidateActivationHeights(err) || p == nullptr` derefs first and is
    # no guard at all.
    for a, b in disj:
        t = strip_parens(nz(cond[a:b]))
        if call_obj and t in (call_obj + "==nullptr", "nullptr==" + call_obj, "!" + call_obj):
            if b <= p - (c + 1):
                null_guarded = True
    ok = ok and null_guarded
    if ok:
        st = top_statements(code[s.t0 + 1:s.t1])
        ok = bool(st) and st[-1] == "return1"
    if not ok:
        P.append("%s:%d: no startup refusal on ValidateActivationHeights failure: need "
                 "`if (... == nullptr || !p->ValidateActivationHeights(err)) { ...; return 1; }` "
                 "(the call NEGATED, the braced body ending `return 1;`)" % (rel, n))


def check_p1(f, P, p1_seen):
    """(7) unchecked builders."""
    rel, code = f.rel, f.code
    for name, wrappers in P1_BUILDERS.items():
        for p, call in names_in(f, name):
            n = f.line(p)
            if not call:
                P.append("%s:%d: %s named but not called (function pointer / alias bypasses the P1 self-check)"
                         % (rel, n, name))
                continue
            if f.is_decl(p):
                if rel not in P1_DECL_FILES[name]:
                    P.append("%s:%d: %s declared outside the files that own it" % (rel, n, name))
                continue
            ok = False
            c = f.container(p)
            lam = f.lambdas()
            if c is not None and code[c] == "{" and c in lam and rel in wrappers:
                lb = lam[c]
                body = nz(code[c + 1:f.match[c]])
                arg = f.container(lb)
                w, _ = f.word_before(arg) if arg is not None else ("", 0)
                ok = (re.match(r"return(::)?(\w+::)*%s\(" % name, body) is not None
                      and arg is not None and code[arg] == "(" and w == "BuildSelfCheckedTemplate"
                      and code[arg + 1:lb].strip() == "" and f.func_of(p) == wrappers[rel])
            if ok:
                p1_seen[rel] = p1_seen.get(rel, 0) + 1
            else:
                P.append("%s:%d: %s called outside a BuildSelfCheckedTemplate lambda (call is in %s; it must be "
                         "`return %s(...)` in the lambda passed by %s; template not self-checked, P1)"
                         % (rel, n, name, f.func_of(p) or "<file scope>", name,
                            wrappers.get(rel, "its checked builder")))


def check_vdf(f, P):
    """(9) VDF miner H-1 + P6."""
    rel, code = f.rel, f.code
    writes = [m for m in re.finditer(r"(?<![A-Za-z0-9_])nTime\s*(?:=(?!=)|\+=|-=|\*=|/=|\|=|&=|\^=|<<=|>>=|\+\+|--)"
                                     r"|(?:\+\+|--)\s*(?:[\w.>\-]+[.>])?nTime\b", code)]
    stamps = [m for m in re.finditer(r"(?<![A-Za-z0-9_.>])block\s*\.\s*nTime\s*=\s*stamp\s*;", code)]
    # Lane W's production-policy probe (D-DIL-2026-09-24-4, arrived with RC
    # a0855e58): a local COPY, `CBlock probe = templateOpt->block;`, re-timed to
    # now and judged by EvaluateVDFProductionPolicy, never submitted. Its nTime
    # write is exempt only while the copy is used in nothing but those probe
    # statements (its own nTime, InvalidateCache(), the policy call), so it
    # cannot reach the stamped block. A reference, a second probe, or any other
    # use of `probe` (assigned to block, submitted, moved) voids the exemption.
    probe_decl = list(re.finditer(r"(?<![A-Za-z0-9_])CBlock\s+probe\s*=\s*templateOpt\s*->\s*block\s*;", code))
    probe_uses = list(re.finditer(r"(?<![A-Za-z0-9_])probe(?![A-Za-z0-9_])", code))
    probe_ok = list(re.finditer(r"(?<![A-Za-z0-9_.>:])probe\s*\.\s*nTime(?![A-Za-z0-9_])"
                                r"|(?<![A-Za-z0-9_.>:])probe\s*\.\s*InvalidateCache\s*\(\s*\)"
                                r"|(?<![A-Za-z0-9_])EvaluateVDFProductionPolicy\s*\(\s*probe\s*,", code))
    if len(probe_decl) == 1 and len(probe_uses) == 1 + len(probe_ok):
        writes = [m for m in writes
                  if not re.search(r"(?<![A-Za-z0-9_.>:])probe\s*\.\s*$", code[max(0, m.start() - 40):m.start()])]
    if len(stamps) != 1 or len(writes) != 1:
        P.append("%s: `block.nTime = stamp;` must be the ONLY write of any nTime (found %d stamp(s), %d nTime "
                 "write(s)) -- a wall-clock or unchecked stamp would bypass H-1/P6" % (rel, len(stamps), len(writes)))
        if len(stamps) != 1:
            return
    sp = stamps[0].start()
    fb = f.func_brace(sp)
    if fb is None:
        P.append("%s: the stamp is not inside a function" % rel)
        return
    B, E = fb, f.match[fb]
    seg = code[B:E]

    def pos_of(pattern, label, count=1):
        ms = [B + m.start() for m in re.finditer(pattern, seg)]
        if len(ms) != count:
            P.append("%s: P6/H-1: expected exactly %d %s in the stamping function (found %d)"
                     % (rel, count, label, len(ms)))
            return None
        return ms[0]

    def drop_if(cond, label, wait=False):
        ss = [s for s in f.stmts() if s.kw == "if" and B < s.kw_pos < E and nz(s.cond) == nz(cond)]
        if len(ss) != 1 or not ss[0].braced:
            P.append("%s: P6/H-1: expected exactly one braced `if (%s) {` (%s) in the stamping function (found %d)"
                     % (rel, cond, label, len(ss)))
            return None
        body = code[ss[0].t0 + 1:ss[0].t1]
        st = top_statements(body)
        if not st or st[-1] != "continue":
            P.append("%s:%d: P6/H-1: `if (%s)` must drop the round (end `continue;`)"
                     % (rel, f.line(ss[0].kw_pos), cond))
            return None
        if wait and not DROP_WAIT.search(body):
            P.append("%s:%d: P6 (fold 4): `if (%s)` must wait for a new tip before dropping the round "
                     "(`{ EpochOfflineScope x(&g_chainstate); m_epochCV.wait_for(lk, std::chrono::seconds(N), ...`, "
                     "N > 0), not `continue` straight into another VDF round"
                     % (rel, f.line(ss[0].kw_pos), cond))
            return None
        return ss[0].kw_pos

    order = [
        ("the `if (!havePrevTime)` drop", drop_if("!havePrevTime", "no parent time: drop the round", wait=True)),
        ("the VDFMinerGraceSeconds( call", pos_of(r"\bVDFMinerGraceSeconds\s*\(", "VDFMinerGraceSeconds( call")),
        ("the stampTime declaration", pos_of(re.escape(STAMP_DECL).replace(r"\ ", r"\s*"),
                                             "`%s`" % STAMP_DECL)),
        ("the `if (!stampTime)` drop", drop_if("!stampTime", "no stamp: drop the round", wait=True)),
        ("`uint32_t stamp = *stampTime;`", pos_of(r"\buint32_t\s+stamp\s*=\s*\*\s*stampTime\s*;",
                                                   "`uint32_t stamp = *stampTime;`")),
        ("the VDFMinerBlockForStamp re-sign", pos_of(r"\bstd::optional\s*<\s*CBlock\s*>\s*stamped\s*=\s*"
                                                     r"VDFMinerBlockForStamp\s*\(", "stamped = VDFMinerBlockForStamp(")),
        ("the `if (!stamped)` drop", drop_if("!stamped", "re-sign failed: drop the round")),
        ("`block = *stamped;`", pos_of(r"(?<![A-Za-z0-9_.>])block\s*=\s*\*\s*stamped\s*;", "`block = *stamped;`")),
        ("`block.nTime = stamp;`", sp),
    ]
    if len(re.findall(r"(?<![A-Za-z0-9_.>])stamp\s*=(?!=)", seg)) != 1:
        P.append("%s: P6: `stamp` must be bound exactly once (`uint32_t stamp = *stampTime;`)" % rel)
    last = None
    for label, p in order:
        if p is None:
            return
        if last is not None and p <= last[1]:
            P.append("%s:%d: P6/H-1 order broken in the stamping function: %s must follow %s (drop without a "
                     "parent time, grace wait, stamp, re-sign via VDFMinerBlockForStamp, then `block.nTime = stamp;`)"
                     % (rel, f.line(p), label, last[0]))
            return
        last = (label, p)


def check_template_provider(f, P):
    """(9) both mains hand the VDF miner the self-checked builder."""
    rel, code = f.rel, f.code
    calls = [p for p, call in names_in(f, "SetTemplateProvider") if call and not f.is_decl(p)]
    ok = len(calls) == 1
    if ok:
        o = f.skip_ws(calls[0] + len("SetTemplateProvider"))
        lb = f.skip_ws(o + 1)
        lam = {v: k for k, v in f.lambdas().items()}
        body_brace = lam.get(lb)
        ok = body_brace is not None
        if ok:
            body = code[body_brace + 1:f.match[body_brace]]
            st = top_statements(body)
            ok = (len(st) == 1 and whole_call(st[0][len("return"):], "BuildMiningTemplate") is not None
                  and st[0].startswith("return") and "Unchecked" not in body)
    if not ok:
        P.append("%s: vdf_miner.SetTemplateProvider( must be called once with a lambda whose whole body is "
                 "`return BuildMiningTemplate(...);` (the self-checked builder, P6/P1)" % rel)


def check_heights(f, P):
    """(4)(5)(13) height fields named only where pinned."""
    rel, code = f.rel, f.code
    for field, allowed in HEIGHT_FIELDS.items():
        for p, _ in names_in(f, field):
            n = f.line(p)
            if rel == HEIGHT_ASSIGN_FILE:
                st = _stmt_start(f, p)
                m = re.compile(r"params\s*\.\s*%s\s*=\s*\d+\s*;" % field).match(code, st)
                if not m or not st <= p < m.end():
                    P.append("%s:%d: %s named in chainparams.cpp other than as `params.%s = <integer>;`"
                             % (rel, n, field, field))
                continue
            fn = f.func_of(p)
            short = fn.split("::")[-1] if fn else None
            if rel not in allowed or short not in allowed[rel]:
                what = {"dfmpOverflowFixActivationHeight": "outside DfmpSaturatingMathActive (C-3 miner/validator drift risk)",
                        "v460ActivationHeight": "directly; use the consensus/activation.h predicate",
                        "nBitsConnectInvariantHeight": "directly; use ChainParams::NBitsConnectEqualityInForce (P2, G7)"}
                P.append("%s:%d: %s read %s [in %s]" % (rel, n, field, what[field], fn or "<file scope>"))


def _stmt_start(f, p):
    i = p - 1
    while i >= 0 and f.code[i] not in ";{}":
        i -= 1
    return f.skip_ws(i + 1)


def scan(src_root):
    """-> (problems, fatal). fatal = reasons the census could not run."""
    P, fatal = [], []
    seen_files = set()
    policy_counts = {}
    g11_count_seen = {}
    cbc_seen = {}
    c3_seen = set()
    p1_seen = {}
    g7_seen = set()
    apply_calls = []
    connect_tip_call = []
    unknown_spans = {}
    pending_unknown = []
    tools_main = set()
    belt = {}
    self_check_ok = False
    if not os.path.isdir(src_root):
        fatal.append("%s: not a directory" % src_root)
        return P, fatal
    for rel, raw in walk(src_root, fatal):
        seen_files.add(rel)
        pinned = rel in REQUIRED_FILES or any(re.search(p, rel) for p in F1_OPTIONAL)
        if not pinned and not TRACKED_RE.search(splice(raw)):
            continue
        try:
            f = Src(rel, raw)
        except Refuse as e:
            fatal.append("%s: cannot lex/parse (%s)" % (rel, e))
            continue
        code, keep = f.code, f.keep
        G = Gates(f)

        # (14)/(12) no production file includes the test-only overload
        for m in re.finditer(r"(?m)^[ \t]*#[ \t]*include[ \t]*[<\"]([^>\"]+)[>\"]", keep):
            if m.group(1).replace(chr(92), "/").endswith(TEST_ONLY_HEADER):
                P.append("%s:%d: includes the test-only %s (five-argument ConnectBlockChecks, P7)"
                         % (rel, f.line(m.start()), TEST_ONLY_HEADER))
            if (rel in F1_FILES or any(re.search(p, rel) for p in F1_OPTIONAL)) and \
                    m.group(1).endswith("consensus/activation.h"):
                P.append("%s:%d: F1-owned code includes consensus/activation.h" % (rel, f.line(m.start())))

        # (2) F1 isolation
        if rel in F1_FILES or any(re.search(p, rel) for p in F1_OPTIONAL):
            for m in V460_TOKEN.finditer(code):
                P.append("%s:%d: activation predicate read in F1-owned code (%s)" % (rel, f.line(m.start()), m.group()))
        if rel == "consensus/chain.cpp":
            belt = check_belt(f, raw, P)

        # (5) P5 removed seam
        for name in REMOVED_NAMES:
            for p, _ in names_in(f, name):
                P.append("%s:%d: %s was removed (P5); use V460RulesStateAtSeam" % (rel, f.line(p), name))

        # (1)(11) tier-G predicates
        for m in PRED_RE.finditer(code):
            p, pred = m.start(), m.group(1)
            n = f.line(p)
            j = f.skip_ws(m.end())
            is_call = j < len(code) and code[j] == "("
            if not is_call:
                P.append("%s:%d: tier-G predicate %s named but not called (alias / pointer / using)" % (rel, n, pred))
                continue
            if rel in POLICY_SITES:
                key = (None if f.is_decl(p) else f.func_of(p), pred)
                policy_counts.setdefault(rel, {})
                policy_counts[rel][key] = policy_counts[rel].get(key, 0) + 1
                continue
            if f.is_decl(p):
                P.append("%s:%d: tier-G predicate %s declared outside its pinned definition files" % (rel, n, pred))
                continue
            if rel == "consensus/connect_checks.cpp":
                ln = nz(code[code.rfind("\n", 0, p) + 1:code.find("\n", p)])
                if ln in [nz(x) for x in G11_COUNT_LINES]:
                    g11_count_seen[ln] = g11_count_seen.get(ln, 0) + 1
                    continue
            g = G.dominating(p)
            if g == "ACTIVE":
                continue
            if g == "UNKNOWN":
                pending_unknown.append((rel, p, n, pred, code[code.rfind("\n", 0, p) + 1:code.find("\n", p)].strip()))
                continue
            P.append("%s:%d: ungated call of a tier-G predicate: %s" % (rel, n, code[max(0, code.rfind("\n", 0, p) + 1):
                                                                                   code.find("\n", p)].strip()))

        # (10) positive inventory
        if rel == "consensus/connect_checks.cpp":
            unknown_spans[rel] = inventory(f, P)

        # (3)(12) ConnectBlockChecks
        check_calls_p7(f, P, cbc_seen)
        if rel == "consensus/chain.cpp":
            for key, ps in cbc_seen.items():
                if key[0] == rel:
                    connect_tip_call.extend(ps)
        for p, call in names_in(f, "ApplyBlock"):
            if not call:
                P.append("%s:%d: ApplyBlock named but not called (pointer / alias)" % (rel, f.line(p)))
            elif not f.is_decl(p):
                apply_calls.append((rel, p, f.func_of(p), f.line(p)))

        # (4) C-3 readers
        if rel in C3_READERS and any(call and not f.is_decl(p) for p, call in names_in(f, "DfmpSaturatingMathActive")):
            c3_seen.add(rel)
        check_heights(f, P)

        # (13) G7 one predicate
        for p, call in names_in(f, "NBitsConnectEqualityInForce"):
            if call and not f.is_decl(p):
                fn = f.func_of(p)
                if (rel, fn) in G7_CALLERS:
                    g7_seen.add((rel, fn))

        # (7) P1
        check_p1(f, P, p1_seen)
        if rel == SELF_CHECK_FILE:
            for p, call in names_in(f, "CheckBlockTemplate"):
                if call and not f.is_decl(p) and f.func_of(p) == "BuildSelfCheckedTemplate":
                    self_check_ok = True

        # (6) startup refusal, (9) template provider
        if rel in MAINS:
            check_startup(f, P)
            check_template_provider(f, P)
        # (9) VDF miner
        if rel == VDF_MINER:
            check_vdf(f, P)
        # (11) the tool defines main
        if rel in TOOL_FILES:
            for p, call in names_in(f, "main"):
                if call and f.is_decl(p) and f.body_after_params(p + 4) is not None:
                    tools_main.add(rel)

    # ---- (14) pinned files
    for rel in REQUIRED_FILES:
        if rel not in seen_files:
            fatal.append("%s: pinned file missing -- this census cannot check what it claims" % rel)

    # ---- (1) UNKNOWN-only calls: only at the pinned G5 site
    for rel, p, n, pred, txt in pending_unknown:
        if not any(a < p < b for a, b in unknown_spans.get(rel, [])):
            P.append("%s:%d: ungated call of a tier-G predicate (V460RuleState::UNKNOWN alone is not a gate "
                     "outside the pinned G5 site): %s" % (rel, n, txt))

    # ---- (10) G11 log-only counting branches: each pinned line exactly once
    if "consensus/connect_checks.cpp" in seen_files:
        for x in G11_COUNT_LINES:
            if g11_count_seen.get(nz(x), 0) != 1:
                P.append("consensus/connect_checks.cpp: inventory G11: the below-height counting branch `%s` "
                         "must appear exactly once" % x)
    # ---- (11) policy identities
    for rel, want in POLICY_SITES.items():
        got = policy_counts.get(rel, {})
        if got != want:
            diff = sorted(set(want) | set(got), key=str)
            detail = ", ".join("%s/%s: pinned %d got %d" % (k[0] or "<decl>", k[1], want.get(k, 0), got.get(k, 0))
                               for k in diff if want.get(k, 0) != got.get(k, 0))
            P.append("%s: policy/definition calls of tier-G predicates differ from the pinned identities (%s) -- "
                     "classify the call (policy or gated) and update POLICY_SITES" % (rel, detail))
    for rel in TOOL_FILES:
        if rel in seen_files and rel not in tools_main:
            P.append("%s: must define main() (a standalone tool cannot be linked into a node)" % rel)

    # ---- (3)
    for key in sorted(CBC_CALLERS):
        if len(cbc_seen.get(key, [])) != 1:
            P.append("%s: expected exactly one ConnectBlockChecks call in %s at height %s (found %d) -- "
                     "is MISSING or duplicated" % (key[0], key[1], key[2], len(cbc_seen.get(key, []))))
    if len(apply_calls) != 1 or apply_calls[0][0] != "consensus/chain.cpp" or apply_calls[0][2] != CONNECT_TIP \
            or len(connect_tip_call) != 1 or not connect_tip_call[0] < apply_calls[0][1]:
        P.append("ApplyBlock must be called exactly once in non-test code, in %s after its ConnectBlockChecks "
                 "call (found: %s)" % (CONNECT_TIP, ["%s:%d in %s" % (r, n, fn) for r, _, fn, n in apply_calls]))
    # ---- (4)
    for rel in C3_READERS:
        if rel in seen_files and rel not in c3_seen:
            P.append("%s: does not call DFMP::DfmpSaturatingMathActive (C-3 mirror)" % rel)
    # ---- (13)
    for rel, fn in sorted(G7_CALLERS):
        if rel in seen_files and (rel, fn) not in g7_seen:
            P.append("%s: %s does not call ChainParams::NBitsConnectEqualityInForce (P2, one predicate for G7)"
                     % (rel, fn))
    # ---- (7)
    for name, wrappers in P1_BUILDERS.items():
        for rel in wrappers:
            if rel in seen_files and p1_seen.get(rel, 0) != 1:
                P.append("%s: expected exactly one self-checked call of its unchecked template builder "
                         "(BuildSelfCheckedTemplate, P1); found %d" % (rel, p1_seen.get(rel, 0)))
    if SELF_CHECK_FILE in seen_files and not self_check_ok:
        P.append("%s: BuildSelfCheckedTemplate does not call CheckBlockTemplate (the P1 self-check is gone)"
                 % SELF_CHECK_FILE)
    return P, fatal


def check_belt(f, raw, P):
    """(2)(8) the work belt in chain.cpp."""
    rel, code, keep = f.rel, f.code, f.keep
    text = splice(raw)
    nb, ne = text.count(CHAIN_BELT_BEGIN), text.count(CHAIN_BELT_END)
    b, e = text.find(CHAIN_BELT_BEGIN), text.find(CHAIN_BELT_END)
    if not (nb == 1 and ne == 1 and b < e):
        P.append("%s: work-belt markers must appear exactly once each, end after begin "
                 "(begin x%d, end x%d) -- the F1 exempt region would be wrong" % (rel, nb, ne))
        for m in V460_TOKEN.finditer(code):
            P.append("%s:%d: activation predicate read outside ConnectTip's work belt" % (rel, f.line(m.start())))
        return {}
    bl, el = f.line(b), f.line(e)
    for pos, mk in ((b, CHAIN_BELT_BEGIN), (e, CHAIN_BELT_END)):
        if mk in keep[pos - 5:pos + len(mk) + 5]:
            P.append("%s:%d: work-belt marker %r must be in a comment, not code or a string" % (rel, f.line(pos), mk))
        if f.func_of(pos) != CONNECT_TIP:
            P.append("%s:%d: work-belt marker %r must be inside %s (found in %s)"
                     % (rel, f.line(pos), mk, CONNECT_TIP, f.func_of(pos)))
    if el - bl != BELT_SPAN_LINES:
        P.append("%s:%d: the work belt spans %d lines, pinned %d -- the F1 exempt region moved; review it and "
                 "update BELT_SPAN_LINES" % (rel, el, el - bl, BELT_SPAN_LINES))
    inside = 0
    for m in V460_TOKEN.finditer(code):
        n = f.line(m.start())
        if bl <= n <= el:
            inside += 1
        else:
            P.append("%s:%d: activation predicate read outside ConnectTip's work belt" % (rel, n))
    if inside != BELT_ACTIVATION_READS:
        P.append("%s: %d activation-predicate read(s) inside the work belt, pinned %d" % (rel, inside, BELT_ACTIVATION_READS))
    return {"begin": bl, "end": el}


# --------------------------------------------------------------------------
# self-test: a clean fixture that must pass, positive controls that must
# pass, and must-fail fixtures (each must fail for its stated reason)
# --------------------------------------------------------------------------
CC_GATE = """\
    const V460RuleState v460 = V460RulesState(Dilithion::g_chainParams, nHeight);
    const bool v460Apply = V460RulesMayApply(v460);
    auto GatedReject = [&](const std::string& why) -> bool {
        error = why;
        if (v460 == V460RuleState::UNKNOWN && pfStateUnavailable) {
            *pfStateUnavailable = true;
        }
        return false;
    };
"""
CC_G1 = """\
        if (v460Apply && !TxRules::IsValidTxVersion(tx->nVersion)) {
            return GatedReject("ConnectBlockChecks: transaction version out of range");
        }
"""
CC_G11_ID = """\
        if (v460Apply && IsUndoRangeTxid(txid)) {
            return GatedReject("ConnectBlockChecks: transaction id is in the reserved range");
        }
        if (v460 == V460RuleState::INACTIVE && IsUndoRangeTxid(txid)) {
            ++g11Ids;
        }
"""
CC_G11_IN = """\
                if (v460Apply && IsUndoRangeOutpoint(txin.prevout)) {
                    return GatedReject("ConnectBlockChecks: input not found");
                }
                if (v460 == V460RuleState::INACTIVE && IsUndoRangeOutpoint(txin.prevout)) {
                    ++g11Inputs;
                }
"""
CC_G11_LOG = """\
    if (g11Inputs + g11Ids >= 1) {
        error = "log only";
    }
"""
CC_G10 = """\
            if (v460Apply && !TxRules::HeightLockTimeSatisfied(*tx, static_cast<uint32_t>(nHeight))) {
                return GatedReject("ConnectBlockChecks: transaction is not final");
            }
"""
CC_G2 = """\
                    if (TxRules::IsTimeBasedRelativeLock(tx->nVersion, txin.nSequence)) {
                        return GatedReject("ConnectBlockChecks: BIP-68 time-based relative locktime");
                    }
"""
CC_G3 = """\
                    if (!TxRules::RelativeBlockLockSatisfied(static_cast<uint32_t>(nHeight),
                                                             spentHeight, req)) {
                        return GatedReject("ConnectBlockChecks: BIP-68 relative locktime not satisfied");
                    }
"""
CC_G5_ACTIVE = """\
    if (v460 == V460RuleState::ACTIVE) {
        std::string cbErr;
        if (!blockValidator.CheckCoinbase(*txs[0], static_cast<uint32_t>(nHeight),
                                          totalFees, cbErr)) {
            error = "ConnectBlockChecks: coinbase check failed: " + cbErr;
            return false;
        }
    } else {
"""
CC_G5_CAP = """\
        if (!CheckCoinbaseValueCap(*txs[0], nHeight, totalFees, error)) {
            return false;
        }
"""
CC_G5_UNKNOWN = """\
        if (v460 == V460RuleState::UNKNOWN) {
            std::string cbErr;
            if (!blockValidator.CheckCoinbase(*txs[0], static_cast<uint32_t>(nHeight),
                                              totalFees, cbErr)) {
                return GatedReject("ConnectBlockChecks: coinbase check failed: " + cbErr);
            }
        }
"""
CONNECT_CHECKS_CPP = (
    "#include <consensus/connect_checks.h>\n"
    "#include <consensus/activation.h>\n"
    "bool CheckCoinbaseValueCap(const CTransaction& coinbase, int nHeight,\n"
    "                           CAmount totalFees, std::string& error)\n"
    "{\n    return true;\n}\n"
    "bool ConnectBlockChecks(const CBlock& block,\n                        CUTXOSet& utxoSet,\n"
    "                        int nHeight,\n                        bool fVerifyScripts,\n"
    "                        std::string& error,\n                        bool* pfStateUnavailable,\n"
    "                        int* pFailedTxIdx)\n{\n"
    "    if (pfStateUnavailable) {\n        *pfStateUnavailable = false;\n    }\n"
    + CC_GATE +
    "    CBlockValidator blockValidator;\n    std::vector<CTransactionRef> txs;\n    CAmount totalFees = 0;\n"
    "    for (size_t txIdx = 0; txIdx < txs.size(); ++txIdx) {\n"
    "        const CTransactionRef& tx = txs[txIdx];\n        const bool isCoinbase = (txIdx == 0);\n"
    + CC_G1 + CC_G11_ID +
    "        if (!isCoinbase) {\n"
    + CC_G10 +
    "            for (size_t i = 0; i < tx->vin.size(); ++i) {\n"
    "                const CTxIn& txin = tx->vin[i];\n                uint32_t spentHeight = 0;\n"
    + CC_G11_IN +
    "                if (v460Apply && TxRules::RelativeLockApplies(tx->nVersion, txin.nSequence)) {\n"
    + CC_G2 +
    "                    const uint32_t req = txin.nSequence & TxRules::SEQUENCE_LOCKTIME_MASK;\n"
    + CC_G3 +
    "                }\n            }\n        }\n    }\n"
    + CC_G5_ACTIVE + CC_G5_CAP + CC_G5_UNKNOWN +
    "    }\n" + CC_G11_LOG + "    return true;\n}\n"
    "TemplateCheckResult CheckBlockTemplate(const CBlock& block, CUTXOSet& utxoSet, int nHeight,\n"
    "                                       std::string& error, uint256* pOffendingTxid)\n{\n"
    "    bool fStateUnavailable = false;\n    int failedIdx = -1;\n"
    "    if (ConnectBlockChecks(block, utxoSet, nHeight, /*fVerifyScripts=*/false,\n"
    "                           error, &fStateUnavailable, &failedIdx)) {\n"
    "        return TemplateCheckResult::PASS;\n    }\n"
    "    if (fStateUnavailable) {\n        return TemplateCheckResult::STATE_UNAVAILABLE;\n    }\n"
    "    return TemplateCheckResult::FAIL_BLOCK;\n}\n")
CONNECT_CHECKS_H = (
    "bool ConnectBlockChecks(const CBlock& block,\n                        CUTXOSet& utxoSet,\n"
    "                        int nHeight,\n                        bool fVerifyScripts,\n"
    "                        std::string& error,\n                        bool* pfStateUnavailable,\n"
    "                        int* pFailedTxIdx = nullptr);\n"
    "bool CheckCoinbaseValueCap(const CTransaction& coinbase, int nHeight,\n"
    "                           CAmount totalFees, std::string& error);\n")
BELT = ("    // =====\n    // WORK is checked on EVERY connect path (audit CON-13(a)).\n    // =====\n"
        + "".join("    // belt line\n" for _ in range(BELT_SPAN_LINES - 6)) +
        "    if (Dilithion::g_chainParams &&\n"
        "        Dilithion::g_chainParams->NBitsConnectEqualityInForce(pindex->nHeight)) {\n"
        "        return false;\n    }\n"
        "    // Round-2c (F2): single branding policy for the DFMP family\n")
CHAIN_CPP = (
    "#include <consensus/chain.h>\n"
    "bool CChainState::ConnectTip(CBlockIndex* pindex, const CBlock& block)\n{\n"
    + BELT +
    "    if (pUTXOSet != nullptr) {\n        std::string connectError;\n"
    "        bool fConnectStateUnavailable = false;\n"
    "        if (!ConnectBlockChecks(block, *pUTXOSet, pindex->nHeight,\n"
    "                                fVerifyScripts, connectError,\n"
    "                                &fConnectStateUnavailable)) {\n"
    "            if (fConnectStateUnavailable) {\n                return false;\n            }\n"
    "            return false;\n        }\n    }\n"
    "    if (!pUTXOSet->ApplyBlock(block, pindex->nHeight, blockHash)) {\n        return false;\n    }\n"
    "    return true;\n}\n")
STARTUP = """\
    {
        std::string activationErr = "no chain params loaded";
        if (Dilithion::g_chainParams == nullptr ||
            !Dilithion::g_chainParams->ValidateActivationHeights(activationErr)) {
            std::cerr << "FATAL: inconsistent activation heights: " << activationErr << std::endl;
            return 1;
        }
    }
"""
PROVIDER = """\
    vdf_miner.SetTemplateProvider([&blockchain, &wallet]() -> std::optional<CBlockTemplate> {
        return BuildMiningTemplate(blockchain, wallet, false, g_node_state.mining_address_override);
    });
"""
MAIN_CPP = (
    "static std::optional<CBlockTemplate> BuildMiningTemplateUnchecked(CBlockchainDB& blockchain, "
    "const TemplateExclusion& excludedTxids) {\n"
    "    bool dfmpSat = DFMP::DfmpSaturatingMathActive(static_cast<int>(nHeight));\n"
    "    return std::nullopt;\n}\n"
    "std::optional<CBlockTemplate> BuildMiningTemplate(CBlockchainDB& blockchain, CWallet& wallet, "
    "bool verbose = false) {\n"
    "    return BuildSelfCheckedTemplate(\n"
    "        [&](const TemplateExclusion& excluded) {\n"
    "            return BuildMiningTemplateUnchecked(blockchain, excluded);\n"
    "        },\n        g_utxo_set.load());\n}\n"
    "int main(int argc, char* argv[]) {\n" + STARTUP + PROVIDER + "    return 0;\n}\n")
CONTROLLER_CPP = (
    "std::optional<CBlockTemplate> BuildSelfCheckedTemplate(const TemplateBuildFn& build,\n"
    "                                                       CUTXOSet* utxoSet, std::string* pError)\n{\n"
    "    std::optional<CBlockTemplate> t = build(excluded);\n"
    "    TemplateCheckResult r = CheckBlockTemplate(t->block, *utxoSet, static_cast<int>(t->nHeight), err, &off);\n"
    "    return t;\n}\n"
    "std::optional<CBlockTemplate> CMiningController::CreateBlockTemplate(CTxMemPool& mempool, CUTXOSet& utxoSet,\n"
    "                                                                     std::string& error)\n{\n"
    "    return BuildSelfCheckedTemplate(\n"
    "        [&](const TemplateExclusion& excluded) {\n"
    "            return CreateBlockTemplateUnchecked(mempool, utxoSet, error, excluded);\n"
    "        },\n        &utxoSet, &error);\n}\n"
    "std::optional<CBlockTemplate> CMiningController::CreateBlockTemplateUnchecked(\n"
    "    CTxMemPool& mempool, CUTXOSet& utxoSet, std::string& error, const TemplateExclusion& excluded)\n{\n"
    "    bool dfmpSat = DFMP::DfmpSaturatingMathActive(static_cast<int>(nHeight));\n"
    "    return std::nullopt;\n}\n")
FX_WAIT = """\
                std::unique_lock<std::mutex> lk(m_epochMutex);
                {
                    EpochOfflineScope offline(&g_chainstate);
                    m_epochCV.wait_for(lk, std::chrono::seconds(10),
                                       [this] { return m_epochChanged || !m_running; });
                }
                m_epochChanged = false;
"""
VDF_MINER_CPP = """\
void CVDFMiner::MiningLoop()
{
    while (m_running) {
        if (VDFWindowRulesEnabled(Dilithion::g_chainParams)) {
            CBlock probe = templateOpt->block;
            if (GetTime() > static_cast<int64_t>(probe.nTime)) {
                probe.nTime = static_cast<uint32_t>(GetTime());
                probe.InvalidateCache();
            }
            const VDFWindowVerdict pv = g_chainstate.EvaluateVDFProductionPolicy(probe, policyWhy);
        }
        if (Dilithion::g_chainParams && Dilithion::g_chainParams->minBlockTimestampGap > 0) {
            int minGap = Dilithion::g_chainParams->minBlockTimestampGap;
            uint32_t prevTime = 0;
            bool havePrevTime = false;
            if (const CBlockIndex* pprevIdx = g_chainstate.GetBlockIndex(block.hashPrevBlock)) {
                prevTime = pprevIdx->nTime;
                havePrevTime = true;
            }
            if (!havePrevTime) {
""" + FX_WAIT + """                continue;
            }
            int graceRemaining = VDFMinerGraceSeconds(static_cast<int64_t>(sinceHeight), GetTime(),
                                                      havePrevTime, prevTime, minGap);
            const std::optional<uint32_t> stampTime = VDFMinerStampTime(GetTime(), havePrevTime, prevTime, minGap);
            if (!stampTime) {
                std::cerr << "no valid timestamp" << std::endl;
""" + FX_WAIT + """                continue;
            }
            uint32_t stamp = *stampTime;
            std::optional<CBlock> stamped = VDFMinerBlockForStamp(
                block, stamp, DFMP::kMIKVerifyBackwardWindowSeconds, m_templateProvider,
                prevHash, height, minerAddr,
                [&](CBlock& b) { return FinalizeVDFBlock(b, result, minerAddr, height); });
            if (!stamped) {
                continue;
            }
            block = *stamped;
            block.nTime = stamp;
            block.InvalidateCache();
        }
    }
}
"""
CHAINPARAMS_H = """\
class ChainParams {
public:
    int nBitsConnectInvariantHeight = 0;
    int v460ActivationHeight = 0;
    int dfmpOverflowFixActivationHeight;
    bool ValidateActivationHeights(std::string& error) const {
        if (dfmpOverflowFixActivationHeight != v460ActivationHeight) {
            error = "DIL dfmpOverflowFixActivationHeight mismatch";
            return false;
        }
        if (nBitsConnectInvariantHeight != v460ActivationHeight) {
            return false;
        }
        return true;
    }
    bool NBitsConnectEqualityInForce(int nHeight) const {
        return nBitsConnectInvariantHeight > 0 && nHeight >= nBitsConnectInvariantHeight;
    }
};
"""
CLEAN = {
    "consensus/connect_checks.cpp": CONNECT_CHECKS_CPP,
    "consensus/connect_checks.h": CONNECT_CHECKS_H,
    "consensus/chain.cpp": CHAIN_CPP,
    "consensus/activation.h": (
        "enum class V460RuleState { INACTIVE, ACTIVE, UNKNOWN };\n"
        "inline V460RuleState V460RulesState(const Dilithion::ChainParams* p, int nHeight)\n{\n"
        "    if (p == nullptr) {\n        return V460RuleState::UNKNOWN;\n    }\n"
        "    return nHeight >= p->v460ActivationHeight ? V460RuleState::ACTIVE : V460RuleState::INACTIVE;\n}\n"
        "inline V460RuleState V460RulesStateAtSeam(const Dilithion::ChainParams* p, int nHeight)\n{\n"
        "    if (nHeight < 0) {\n"
        "        return p->v460ActivationHeight <= 0 ? V460RuleState::ACTIVE : V460RuleState::UNKNOWN;\n    }\n"
        "    return V460RulesState(p, nHeight);\n}\n"),
    "core/chainparams.h": CHAINPARAMS_H,
    "core/chainparams.cpp": (
        "ChainParams ChainParams::Mainnet() {\n    ChainParams params;\n"
        "    params.nBitsConnectInvariantHeight = 114000;  // == v460ActivationHeight\n"
        "    params.v460ActivationHeight = 114000;\n    params.dfmpOverflowFixActivationHeight = 114000;\n"
        "    return params;\n}\n"),
    "dfmp/dfmp.cpp": (
        "namespace DFMP {\nbool DfmpSaturatingMathActive(int height)\n{\n"
        "    return Dilithion::g_chainParams != nullptr &&\n"
        "           height >= Dilithion::g_chainParams->dfmpOverflowFixActivationHeight;\n}\n}\n"),
    "consensus/pow.cpp": "bool CheckHeat(int height)\n{\n    bool s = DFMP::DfmpSaturatingMathActive(height);\n    return s;\n}\n",
    "node/ibd_coordinator.cpp": (
        "bool CIbdCoordinator::DefaultVerifyBackingBlock(const Dilithion::ChainParams* params, CBlockIndex* pidx)\n{\n"
        "    if (params->NBitsConnectEqualityInForce(pidx->nHeight)) {\n        return true;\n    }\n"
        "    return false;\n}\n"),
    "miner/controller.cpp": CONTROLLER_CPP,
    "miner/vdf_miner.cpp": VDF_MINER_CPP,
    "node/dilithion-node.cpp": MAIN_CPP,
    "node/dilv-node.cpp": MAIN_CPP,
    "consensus/vdf_validation.cpp": "bool CheckWindow(int h)\n{\n    return h > 0;\n}\n",
    "consensus/vdf_validation.h": "bool CheckWindow(int h);\n",
    "vdf/cooldown_tracker.cpp": "int Cooldown(int h)\n{\n    return h;\n}\n",
    "vdf/cooldown_tracker.h": "int Cooldown(int h);\n",
}


def policy_fixture(rel, extra=None):
    """Text for a pinned policy file: one function per pinned identity."""
    by_func = {}
    for (fn, pred), cnt in POLICY_SITES[rel].items():
        by_func.setdefault(fn, []).extend([pred] * cnt)
    for (fn, pred) in (extra or []):
        by_func.setdefault(fn, []).append(pred)
    out = []
    for fn in sorted(by_func, key=str):
        preds = by_func[fn]
        if fn is None:
            # a predicate that is also a pinned enclosing function is defined by that function
            out.extend("bool %s(int x%d);\n" % (pred, i) for i, pred in enumerate(preds)
                       if pred not in by_func)
        else:
            out.append("int %s()\n{\n" % fn)
            out.extend("    if (!v.%s(1)) {\n        return 0;\n    }\n" % pred for pred in preds)
            out.append("    return 1;\n}\n")
    if rel in TOOL_FILES and "main" not in by_func:
        out.append("int main(int argc, char** argv)\n{\n    return 0;\n}\n")
    return "".join(out)


def _sub(text, old, new, count=1):
    if old not in text:
        raise AssertionError("fixture edit target not found: %r" % old)
    return text.replace(old, new, count)


NEW_FILE = "consensus/new_rule.cpp"


def fixtures():
    """(name, overrides, expected problem substring or None for must-PASS, tag)."""
    cc, ch, mn, ct, vm = (CLEAN["consensus/connect_checks.cpp"], CLEAN["consensus/chain.cpp"],
                          CLEAN["node/dilithion-node.cpp"], CLEAN["miner/controller.cpp"], CLEAN["miner/vdf_miner.cpp"])
    gate_fn = ("bool NewRule(const CTransaction& tx, int nHeight)\n{\n"
               "    const V460RuleState v460 = V460RulesState(Dilithion::g_chainParams, nHeight);\n"
               "    const bool v460Apply = V460RulesMayApply(v460);\n%s    return true;\n}\n")
    F = [
        # ---------------- must PASS
        ("clean fixture passes", {}, None, "base"),
        ("control: a gated call in a new file passes (the analysis is not fail-everything)",
         {NEW_FILE: gate_fn % "    if (v460Apply && !TxRules::IsValidTxVersion(tx.nVersion)) {\n        return false;\n    }\n"},
         None, "S6-h/seat"),
        ("control: a call in the braced body of `if (v460 == ACTIVE)` passes",
         {NEW_FILE: gate_fn % "    if (v460 == V460RuleState::ACTIVE) {\n        if (!TxRules::IsValidTxVersion(tx.nVersion)) {\n"
                              "            return false;\n        }\n    }\n"}, None, "seat"),
        ("control: raw strings, digit separators and u8'a' do not confuse the lexer",
         {NEW_FILE: "const char* s = R\"x(IsValidTxVersion( /* \" )x\";\nint k = 5'000; char c = u8'a';\n"
                    "const char* u = \"see http://x /* not a comment\";\n"}, None, "seat"),
        # ---------------- (1) domination
        ("ungated call is caught",
         {"consensus/connect_checks.cpp": _sub(cc, "v460Apply && !TxRules::IsValidTxVersion", "!TxRules::IsValidTxVersion")},
         "ungated call", "base"),
        ("comment is not a gate",
         {"consensus/connect_checks.cpp": _sub(cc, "        if (v460Apply && !TxRules::IsValidTxVersion",
                                               "        // v460Apply\n        /* V460RulesActive */ if (!TxRules::IsValidTxVersion")},
         "ungated call", "base"),
        ("nearby-but-unrelated token: `bool v460Apply = false;` above an unconditional reject",
         {NEW_FILE: "bool NewRule(const CTransaction& tx)\n{\n    bool v460Apply = false;\n"
                    "    if (!TxRules::IsValidTxVersion(tx.nVersion)) {\n        return false;\n    }\n    return v460Apply;\n}\n"},
         "ungated call", "seat"),
        ("non-canonical gate variable (`bool v460Apply = true;`) is not a gate",
         {NEW_FILE: "bool NewRule(const CTransaction& tx)\n{\n    bool v460Apply = true;\n"
                    "    if (v460Apply && !TxRules::IsValidTxVersion(tx.nVersion)) {\n        return false;\n    }\n"
                    "    return true;\n}\n"}, "ungated call", "seat"),
        ("a canonical gate re-bound in the function (lambda capture) is not a gate",
         {NEW_FILE: gate_fn % "    auto f = [v460Apply = true]() { return v460Apply; };\n"
                              "    if (v460Apply && !TxRules::IsValidTxVersion(tx.nVersion)) {\n        return false;\n    }\n"},
         "ungated call", "seat"),
        ("a gate built from a constant state (`V460RulesMayApply(V460RuleState::ACTIVE)`) is not a gate",
         {NEW_FILE: "bool NewRule(const CTransaction& tx)\n{\n    const bool v460Apply = V460RulesMayApply(V460RuleState::ACTIVE);\n"
                    "    if (v460Apply && !TxRules::IsValidTxVersion(tx.nVersion)) {\n        return false;\n    }\n"
                    "    return true;\n}\n"}, "ungated call", "seat"),
        ("V460RuleState::UNKNOWN alone is not a gate outside the pinned G5 site",
         {NEW_FILE: gate_fn % "    if (v460 == V460RuleState::UNKNOWN) {\n        if (!TxRules::IsValidTxVersion(tx.nVersion)) {\n"
                              "            return false;\n        }\n    }\n"}, "UNKNOWN alone", "seat"),
        ("a gate in the if whose ELSE-branch holds the call is not a gate",
         {NEW_FILE: gate_fn % "    if (v460Apply) {\n        return true;\n    } else {\n"
                              "        if (!TxRules::IsValidTxVersion(tx.nVersion)) {\n            return false;\n        }\n    }\n"},
         "ungated call", "seat"),
        ("`||` in the controlling condition defeats the gate",
         {NEW_FILE: gate_fn % "    if (v460Apply || !TxRules::IsValidTxVersion(tx.nVersion)) {\n        return false;\n    }\n"},
         "ungated call", "seat"),
        ("gate in the condition, but the REJECTION is on the fall-through path",
         {NEW_FILE: gate_fn % "    if (v460Apply && TxRules::IsValidTxVersion(tx.nVersion)) {\n        return true;\n    }\n"
                              "    return false;\n"}, "ungated call", "seat"),
        ("gate in the condition, but the rejection is in the ELSE-branch",
         {NEW_FILE: gate_fn % "    if (v460Apply && TxRules::IsValidTxVersion(tx.nVersion)) {\n        return true;\n    } else {\n"
                              "        return false;\n    }\n"}, "ungated call", "seat"),
        ("a gate inside a dead `#if 0` branch is not a gate",
         {NEW_FILE: gate_fn % "#if 0\n    if (v460Apply &&\n#else\n    if (\n#endif\n"
                              "        !TxRules::IsValidTxVersion(tx.nVersion)) {\n        return false;\n    }\n"},
         "ungated call", "seat"),
        ("a gate hidden behind a live #ifdef between the if and the call is refused",
         {NEW_FILE: gate_fn % "    if (v460Apply &&\n#ifdef NEVER_DEFINED\n        true &&\n#endif\n"
                              "        !TxRules::IsValidTxVersion(tx.nVersion)) {\n        return false;\n    }\n"},
         "ungated call", "seat"),
        ("multi-line predicate call (name and paren on different lines) is caught",
         {NEW_FILE: "bool NewRule(const CTransaction& tx)\n{\n    if (!TxRules::IsValidTxVersion\n        (tx.nVersion)) {\n"
                    "        return false;\n    }\n    return true;\n}\n"}, "ungated call", "S6-g/seat"),
        ("a `/*` inside a string literal no longer hides a later ungated call",
         {NEW_FILE: "bool NewRule(const CTransaction& tx)\n{\n    const char* s = \"/*\"; if (!TxRules::IsValidTxVersion(tx.nVersion)) "
                    "return false; // */\n    return true;\n}\n"}, "ungated call", "seat"),
        ("a predicate aliased through a function pointer is caught",
         {NEW_FILE: "bool NewRule(const CTransaction& tx)\n{\n    auto f = &TxRules::IsValidTxVersion;\n    return f(tx.nVersion);\n}\n"},
         "named but not called", "seat"),
        # ---------------- (10) positive inventory
        ("inventory: G1 gated check deleted",
         {"consensus/connect_checks.cpp": _sub(cc, CC_G1, "")}, "inventory G1", "S6-h/seat"),
        ("inventory: G1 turned into a hard verdict (`return false;`)",
         {"consensus/connect_checks.cpp": _sub(cc, 'return GatedReject("ConnectBlockChecks: transaction version out of range");',
                                               "return false;")}, "inventory G1", "S6-h"),
        ("inventory: G10 gated check deleted",
         {"consensus/connect_checks.cpp": _sub(cc, CC_G10, "")}, "inventory G10", "S6-h/seat"),
        ("inventory: G11 id test deleted",
         {"consensus/connect_checks.cpp": _sub(cc, CC_G11_ID.split("        if (v460 ==")[0], "")}, "inventory G11 id", "S6-h/seat"),
        ("inventory: G11 input test deleted",
         {"consensus/connect_checks.cpp": _sub(cc, CC_G11_IN.split("                if (v460 ==")[0], "")}, "inventory G11 input", "S6-h/seat"),
        ("inventory: G11 log site deleted",
         {"consensus/connect_checks.cpp": _sub(cc, CC_G11_LOG, "")}, "inventory: the G11 log site", "S6-h"),
        ("inventory: G2 gated check deleted",
         {"consensus/connect_checks.cpp": _sub(cc, CC_G2, "")}, "inventory G2", "S6-h/seat"),
        ("inventory: G3 gated check deleted",
         {"consensus/connect_checks.cpp": _sub(cc, CC_G3, "")}, "inventory G3", "S6-h/seat"),
        ("inventory: G5 full check under ACTIVE deleted",
         {"consensus/connect_checks.cpp": _sub(cc, CC_G5_ACTIVE,
                                               "    if (v460 == V460RuleState::ACTIVE) {\n    } else {\n")},
         "inventory G5 full check", "S6-h/seat"),
        ("inventory: G5 value cap below activation deleted",
         {"consensus/connect_checks.cpp": _sub(cc, CC_G5_CAP, "")}, "inventory G5 value cap", "S6-h/seat"),
        ("inventory: G5 UNKNOWN full check deleted",
         {"consensus/connect_checks.cpp": _sub(cc, CC_G5_UNKNOWN, "")}, "inventory G5 UNKNOWN", "S6-h/seat"),
        ("inventory: the gate bool redefined (`const bool v460Apply = true;`)",
         {"consensus/connect_checks.cpp": _sub(cc, "const bool v460Apply = V460RulesMayApply(v460);",
                                               "const bool v460Apply = true;")}, "gate bool", "S6-h"),
        ("inventory: GatedReject no longer marks UNKNOWN as state-unavailable",
         {"consensus/connect_checks.cpp": _sub(cc, "            *pfStateUnavailable = true;\n", "")},
         "GatedReject must be declared once", "S6-h"),
        # ---------------- (11) policy identities
        ("policy count drift caught",
         {"consensus/tx_validation.cpp": policy_fixture("consensus/tx_validation.cpp",
                                                        [("CTransactionValidator::CheckTransactionBasicImpl", "IsValidTxVersion")])},
         "differ from the pinned identities", "base"),
        ("policy call moved to another function at the same count",
         {"consensus/tx_validation.cpp": policy_fixture("consensus/tx_validation.cpp").replace(
             "CTransactionValidator::CheckTransactionBasicImpl", "CTransactionValidator::ConnectSomething")},
         "differ from the pinned identities", "seat"),
        ("policy check deleted (positive inventory of policy sites)",
         {"node/block_processing.cpp": policy_fixture("node/block_processing.cpp").replace(
             "    if (!v.CheckCoinbase(1)) {\n        return 0;\n    }\n", "", 1)},
         "differ from the pinned identities", "S6-h"),
        ("history tool: an extra call is not a blank cheque",
         {"tools/check_tx_rules_history.cpp": policy_fixture("tools/check_tx_rules_history.cpp",
                                                             [("main", "HeightLockTimeSatisfied")])},
         "differ from the pinned identities", "S6-f/seat"),
        ("history tool without main() (linkable into a node)",
         {"tools/check_tx_rules_history.cpp": policy_fixture("tools/check_tx_rules_history.cpp").replace(
             "int main()", "int replay_main()")}, "must define main()", "S6-f/seat"),
        # ---------------- (2)(8) F1 and the belt
        ("F1-owned reader caught",
         {"consensus/vdf_validation.cpp": "bool g(){ return V460RulesActive(p, h); }\n"}, "F1-owned", "base"),
        ("F1-owned code reading a v460Apply flag caught",
         {"vdf/cooldown_tracker.cpp": "int Cooldown(int h, bool v460Apply)\n{\n    return v460Apply ? h : 0;\n}\n"},
         "F1-owned", "seat"),
        ("chain.cpp reader outside the belt caught",
         {"consensus/chain.cpp": ch + "void X(){ if (V460RulesActive(p, h)) {} }\n"}, "outside ConnectTip", "base"),
        ("chain.cpp activation read inside the belt exceeds the pinned count",
         {"consensus/chain.cpp": _sub(ch, "    // belt line\n", "    bool a = V460RulesActive(Dilithion::g_chainParams, 1);\n")},
         "inside the work belt, pinned", "S6-e"),
        ("chain.cpp begin marker duplicated after end",
         {"consensus/chain.cpp": ch + "// WORK is checked on EVERY connect path\n"}, "exactly once each", "base"),
        ("chain.cpp end marker removed",
         {"consensus/chain.cpp": _sub(ch, "single branding policy", "branding policy")}, "exactly once each", "base"),
        ("work-belt end marker moved down 20 lines (exempt region grows)",
         {"consensus/chain.cpp": _sub(ch, "    // Round-2c (F2): single branding policy for the DFMP family\n",
                                      "    // Round-2c (F2): policy\n" + "    int pad = 0;\n" * 20 +
                                      "    // single branding policy\n")}, "the work belt spans", "S6-e/seat"),
        ("work-belt marker moved into a string (not a comment)",
         {"consensus/chain.cpp": _sub(ch, "    // Round-2c (F2): single branding policy for the DFMP family\n",
                                      "    const char* m = \"single branding policy\";\n")}, "must be in a comment", "S6-e/seat"),
        # ---------------- (3)(12) connect callers, P7
        ("connect caller at a wrong height caught",
         {"consensus/chain.cpp": _sub(ch, "pindex->nHeight,\n", "pindex->nHeight + 1,\n")},
         "unexpected ConnectBlockChecks", "base"),
        ("a second connect caller caught",
         {"node/block_processing.cpp": "void Y()\n{\n    bool f = false;\n    if (!ConnectBlockChecks(b, u, h, true, e, &f)) {\n"
                                       "        return;\n    }\n    (void)f;\n}\n" + policy_fixture("node/block_processing.cpp")},
         "unexpected ConnectBlockChecks", "base"),
        ("missing connect caller caught",
         {"consensus/chain.cpp": _sub(ch, "!ConnectBlockChecks(", "!OtherChecks(")}, "is MISSING", "base"),
        ("ConnectTip ignores the ConnectBlockChecks verdict",
         {"consensus/chain.cpp": _sub(ch, "        if (!ConnectBlockChecks(block", "        bool ok = ConnectBlockChecks(block").replace(
             "&fConnectStateUnavailable)) {", "&fConnectStateUnavailable); if (!ok) {")}, "whole condition", "seat"),
        ("P7: the default on pfStateUnavailable restored",
         {"consensus/connect_checks.h": _sub(CONNECT_CHECKS_H, "bool* pfStateUnavailable,", "bool* pfStateUnavailable = nullptr,")},
         "NO default", "P7"),
        ("P7: a production call with 5 arguments",
         {"consensus/chain.cpp": _sub(ch, "fVerifyScripts, connectError,\n                                &fConnectStateUnavailable)",
                                      "fVerifyScripts, connectError)")}, "sixth argument", "P7"),
        ("P7: a production call passing nullptr",
         {"consensus/chain.cpp": _sub(ch, "&fConnectStateUnavailable)) {", "nullptr)) {")}, "sixth argument", "P7"),
        ("P7: the flag passed but never consulted",
         {"consensus/chain.cpp": _sub(ch, "            if (fConnectStateUnavailable) {\n                return false;\n            }\n", "")},
         "never read after the call", "P7"),
        ("P7: a production file includes the test-only overload",
         {"consensus/pow.cpp": "#include <test/connect_checks_test_util.h>\n" + CLEAN["consensus/pow.cpp"]},
         "test-only", "P7"),
        ("P7: a production 5-argument overload declared elsewhere",
         {"consensus/connect_util.h": "inline bool ConnectBlockChecks(const CBlock& b, CUTXOSet& u, int h, bool v, std::string& e);\n"},
         "declared outside", "P7"),
        ("a second ApplyBlock caller (a connect path that skips the gate)",
         {"node/block_processing.cpp": "void Z()\n{\n    pUTXOSet->ApplyBlock(block, h, hash);\n}\n"
                                       + policy_fixture("node/block_processing.cpp")}, "ApplyBlock must be called", "seat"),
        # ---------------- (4)(5)(13) heights
        ("C-3 mirror that stops reading the predicate",
         {"miner/controller.cpp": ct.replace("DFMP::DfmpSaturatingMathActive(static_cast<int>(nHeight))", "nHeight >= 5")},
         "C-3 mirror", "base"),
        ("C-3 height read outside the predicate",
         {"miner/controller.cpp": ct + "void Z(){ int x = p->dfmpOverflowFixActivationHeight; }\n"},
         "C-3 miner/validator drift", "base"),
        ("C-3 height read in dfmp.cpp outside DfmpSaturatingMathActive",
         {"dfmp/dfmp.cpp": CLEAN["dfmp/dfmp.cpp"] + "int Other(){ return Dilithion::g_chainParams->dfmpOverflowFixActivationHeight; }\n"},
         "C-3 miner/validator drift", "seat"),
        ("direct v460ActivationHeight read caught",
         {"consensus/pow.cpp": CLEAN["consensus/pow.cpp"] + "void W(){ if (h >= p->v460ActivationHeight) {} }\n"},
         "read directly", "base"),
        ("v460ActivationHeight read in activation.h outside the two predicates",
         {"consensus/activation.h": CLEAN["consensus/activation.h"] +
          "inline bool Early(const Dilithion::ChainParams* p, int h)\n{\n    return h + 10 >= p->v460ActivationHeight;\n}\n"},
         "read directly", "seat"),
        ("v460ActivationHeight READ in chainparams.cpp (not an assignment)",
         {"core/chainparams.cpp": CLEAN["core/chainparams.cpp"].replace(
             "    return params;", "    if (params.v460ActivationHeight > 5) {}\n    return params;")},
         "other than as", "seat"),
        ("P5: the removed V460RulesApplyAtSeam reappears",
         {"consensus/activation.h": CLEAN["consensus/activation.h"] +
          "inline bool V460RulesApplyAtSeam(const Dilithion::ChainParams* p, int h)\n{\n    return true;\n}\n"},
         "was removed (P5)", "P5"),
        ("P2: direct nBitsConnectInvariantHeight read in chain.cpp",
         {"consensus/chain.cpp": _sub(ch, "Dilithion::g_chainParams->NBitsConnectEqualityInForce(pindex->nHeight)",
                                      "pindex->nHeight >= Dilithion::g_chainParams->nBitsConnectInvariantHeight")},
         "NBitsConnectEqualityInForce (P2", "P2"),
        ("P2: direct nBitsConnectInvariantHeight read in ibd_coordinator.cpp",
         {"node/ibd_coordinator.cpp": CLEAN["node/ibd_coordinator.cpp"].replace(
             "params->NBitsConnectEqualityInForce(pidx->nHeight)", "pidx->nHeight >= params->nBitsConnectInvariantHeight")},
         "NBitsConnectEqualityInForce (P2", "P2"),
        # ---------------- (6) startup refusal
        ("startup refusal removed from a main",
         {"node/dilv-node.cpp": _sub(mn, STARTUP, "    Dilithion::g_chainParams->ValidateActivationHeights(err);\n")},
         "no startup refusal", "base"),
        ("startup refusal INVERTED (refuses a consistent set, starts on a bad one)",
         {"node/dilv-node.cpp": _sub(mn, "!Dilithion::g_chainParams->ValidateActivationHeights", "Dilithion::g_chainParams->ValidateActivationHeights")},
         "no startup refusal", "S6-a/seat"),
        ("startup refusal result ignored, `return 1;` kept nearby",
         {"node/dilithion-node.cpp": _sub(mn, "        if (Dilithion::g_chainParams == nullptr ||\n"
                                              "            !Dilithion::g_chainParams->ValidateActivationHeights(activationErr)) {",
                                          "        Dilithion::g_chainParams->ValidateActivationHeights(activationErr);\n"
                                          "        if (Dilithion::g_chainParams == nullptr) {")},
         "no startup refusal", "S6-a/seat"),
        ("startup `return 1;` outside the failing branch",
         {"node/dilithion-node.cpp": _sub(mn, "            return 1;\n        }\n", "        }\n        return 1;\n")},
         "no startup refusal", "S6-a/seat"),
        ("startup null test REMOVED (the call derefs a possibly-null params pointer)",
         {"node/dilithion-node.cpp": _sub(mn, "        if (Dilithion::g_chainParams == nullptr ||\n            !Dilithion::g_chainParams->ValidateActivationHeights(activationErr)) {",
                                          "        if (!Dilithion::g_chainParams->ValidateActivationHeights(activationErr)) {")},
         "no startup refusal", "L5-R4-b"),
        ("startup null test AFTER the dereference (reversed order: derefs before it can guard)",
         {"node/dilithion-node.cpp": _sub(mn, "        if (Dilithion::g_chainParams == nullptr ||\n            !Dilithion::g_chainParams->ValidateActivationHeights(activationErr)) {",
                                          "        if (!Dilithion::g_chainParams->ValidateActivationHeights(activationErr) ||\n            Dilithion::g_chainParams == nullptr) {")},
         "no startup refusal", "L5-R4-b"),
        ("startup refusal weakened with `&&`",
         {"node/dilithion-node.cpp": _sub(mn, "!Dilithion::g_chainParams->ValidateActivationHeights(activationErr)",
                                          "!Dilithion::g_chainParams->ValidateActivationHeights(activationErr) && argc > 99")},
         "no startup refusal", "S6-a"),
        # ---------------- (7) P1
        ("P1 self-check bypassed in a main builder",
         {"node/dilithion-node.cpp": _sub(mn, "return BuildSelfCheckedTemplate(", "return Other(")},
         "called outside a BuildSelfCheckedTemplate lambda", "base"),
        ("controller calls its unchecked builder directly",
         {"miner/controller.cpp": ct + "std::optional<CBlockTemplate> CMiningController::CreateBlockTemplate2()\n{\n"
                                       "  return CreateBlockTemplateUnchecked(a, e);\n}\n"},
         "called outside a BuildSelfCheckedTemplate lambda", "base"),
        ("globally-qualified unchecked call `::BuildMiningTemplateUnchecked(` in a main",
         {"node/dilithion-node.cpp": mn + "std::optional<CBlockTemplate> Direct()\n{\n    return ::BuildMiningTemplateUnchecked(a, e);\n}\n"},
         "called outside a BuildSelfCheckedTemplate lambda", "S6-b/seat"),
        ("class-qualified unchecked call `CMiningController::CreateBlockTemplateUnchecked(`",
         {"miner/controller.cpp": ct + "std::optional<CBlockTemplate> Direct(CMiningController& c)\n{\n"
                                       "    return c.CMiningController::CreateBlockTemplateUnchecked(m, u, e, x);\n}\n"},
         "called outside a BuildSelfCheckedTemplate lambda", "S6-b/seat"),
        ("unchecked builder taken as a function pointer",
         {"node/dilv-node.cpp": mn + "auto g_direct = &BuildMiningTemplateUnchecked;\n"},
         "named but not called", "S6-b"),
        ("unchecked call next to (not inside) the BuildSelfCheckedTemplate lambda",
         {"node/dilithion-node.cpp": _sub(mn, "    return BuildSelfCheckedTemplate(\n",
                                          "    auto t = BuildMiningTemplateUnchecked(blockchain, {});\n    return BuildSelfCheckedTemplate(\n")},
         "called outside a BuildSelfCheckedTemplate lambda", "seat"),
        ("BuildSelfCheckedTemplate stops calling CheckBlockTemplate",
         {"miner/controller.cpp": _sub(ct, "TemplateCheckResult r = CheckBlockTemplate(", "TemplateCheckResult r = Pass(")},
         "does not call CheckBlockTemplate", "S6-h"),
        # ---------------- (9) VDF miner
        ("P6: the policy probe's copy flows into the submitted block",
         {"miner/vdf_miner.cpp": _sub(vm, "            const VDFWindowVerdict pv = g_chainstate.EvaluateVDFProductionPolicy(probe, policyWhy);\n", "            const VDFWindowVerdict pv = g_chainstate.EvaluateVDFProductionPolicy(probe, policyWhy);\n            block = probe;\n")},
         "ONLY write of any nTime", "W-merge"),
        ("P6: the policy probe is a reference to the template block",
         {"miner/vdf_miner.cpp": _sub(vm, "CBlock probe = templateOpt->block;", "CBlock& probe = templateOpt->block;")},
         "ONLY write of any nTime", "W-merge"),
        ("P6: a qualified probe (Ns::probe) is not the local copy",
         {"miner/vdf_miner.cpp": _sub(vm, "            const VDFWindowVerdict pv = g_chainstate.EvaluateVDFProductionPolicy(probe, policyWhy);\n", "            const VDFWindowVerdict pv = g_chainstate.EvaluateVDFProductionPolicy(probe, policyWhy);\n            Ns::probe.nTime = static_cast<uint32_t>(GetTime());\n")},
         "ONLY write of any nTime", "W-merge r2"),
        ("P6: the policy probe is submitted",
         {"miner/vdf_miner.cpp": _sub(vm, "            const VDFWindowVerdict pv = g_chainstate.EvaluateVDFProductionPolicy(probe, policyWhy);\n", "            const VDFWindowVerdict pv = g_chainstate.EvaluateVDFProductionPolicy(probe, policyWhy);\n            SubmitBlock(probe);\n")},
         "ONLY write of any nTime", "W-merge"),
        ("VDF re-sign bypassed before the stamp",
         {"miner/vdf_miner.cpp": _sub(vm, "            block = *stamped;\n", "")}, "H-1", "base"),
        ("P6: nTime stamped straight from the wall clock",
         {"miner/vdf_miner.cpp": _sub(vm, "            block.InvalidateCache();\n",
                                      "            block.nTime = static_cast<uint32_t>(GetTime());\n")},
         "ONLY write of any nTime", "P6"),
        ("P6: `if (!stampTime)` no longer drops the round",
         {"miner/vdf_miner.cpp": _sub(vm, "                std::cerr << \"no valid timestamp\" << std::endl;\n" + FX_WAIT +
                                      "                continue;\n",
                                      "                std::cerr << \"no valid timestamp\" << std::endl;\n" + FX_WAIT)},
         "must drop the round", "P6"),
        ("P6: the `if (!havePrevTime)` drop removed",
         {"miner/vdf_miner.cpp": _sub(vm, "            if (!havePrevTime) {\n" + FX_WAIT +
                                          "                continue;\n            }\n", "")}, "!havePrevTime", "P6"),
        ("P6: the havePrevTime drop moved after the grace wait",
         {"miner/vdf_miner.cpp": _sub(_sub(vm, "            if (!havePrevTime) {\n" + FX_WAIT +
                                               "                continue;\n            }\n", ""),
                                      "            const std::optional<uint32_t> stampTime",
                                      "            if (!havePrevTime) {\n" + FX_WAIT + "                continue;\n            }\n"
                                      "            const std::optional<uint32_t> stampTime")}, "must follow", "P6"),
        ("F4: the `if (!stampTime)` drop continues with no wait (the fold-3 busy loop)",
         {"miner/vdf_miner.cpp": _sub(vm, "                std::cerr << \"no valid timestamp\" << std::endl;\n" + FX_WAIT,
                                      "                std::cerr << \"no valid timestamp\" << std::endl;\n")},
         "`if (!stampTime)` must wait", "F4"),
        ("F4: the `if (!havePrevTime)` drop continues with no wait",
         {"miner/vdf_miner.cpp": _sub(vm, "            if (!havePrevTime) {\n" + FX_WAIT, "            if (!havePrevTime) {\n")},
         "`if (!havePrevTime)` must wait", "F4"),
        ("F4: the `!stampTime` wait is ONLINE (no EpochOfflineScope)",
         {"miner/vdf_miner.cpp": _sub(vm, "                std::cerr << \"no valid timestamp\" << std::endl;\n" + FX_WAIT,
                                      "                std::cerr << \"no valid timestamp\" << std::endl;\n" +
                                      FX_WAIT.replace("                    EpochOfflineScope offline(&g_chainstate);\n", ""))},
         "`if (!stampTime)` must wait", "F4"),
        ("F4: the `!stampTime` wait is zero seconds",
         {"miner/vdf_miner.cpp": _sub(vm, "                std::cerr << \"no valid timestamp\" << std::endl;\n" + FX_WAIT,
                                      "                std::cerr << \"no valid timestamp\" << std::endl;\n" +
                                      FX_WAIT.replace("std::chrono::seconds(10)", "std::chrono::seconds(0)"))},
         "`if (!stampTime)` must wait", "F4"),
        ("F4: the `!stampTime` wait sits AFTER the continue (dead code)",
         {"miner/vdf_miner.cpp": _sub(vm, "                std::cerr << \"no valid timestamp\" << std::endl;\n" + FX_WAIT +
                                      "                continue;\n",
                                      "                std::cerr << \"no valid timestamp\" << std::endl;\n"
                                      "                continue;\n" + FX_WAIT)},
         "`if (!stampTime)` must drop the round", "F4"),
        ("P6: stamp re-bound from the wall clock",
         {"miner/vdf_miner.cpp": _sub(vm, "            uint32_t stamp = *stampTime;\n",
                                      "            uint32_t stamp = *stampTime;\n            stamp = GetTime();\n")},
         "bound exactly once", "P6"),
        ("P6: SetTemplateProvider hands the VDF miner the UNCHECKED builder",
         {"node/dilv-node.cpp": _sub(mn, "return BuildMiningTemplate(blockchain, wallet, false,",
                                     "return BuildMiningTemplateUnchecked(blockchain, wallet, false,")},
         "SetTemplateProvider", "P6"),
        # ---------------- (14) fail closed
        ("vdf_miner.cpp missing (renamed) -> COULD NOT RUN", {"miner/vdf_miner.cpp": None}, "COULD NOT RUN", "S6-c/seat"),
        ("an unlexable relevant file (unterminated string) -> COULD NOT RUN",
         {NEW_FILE: "bool NewRule()\n{\n    const char* s = \"open;\n    return TxRules::IsValidTxVersion(1);\n}\n"},
         "COULD NOT RUN", "S6-d"),
        ("unbalanced braces in a relevant file -> COULD NOT RUN",
         {NEW_FILE: "bool NewRule()\n{\n    if (x) {\n    return TxRules::IsValidTxVersion(1);\n}\n"},
         "COULD NOT RUN", "S6-d"),
    ]
    return F


def _materialise(d, overrides):
    files = dict(CLEAN)
    for rel in POLICY_SITES:
        # a pinned file that also carries other clean-fixture content (the node mains, the
        # controller) keeps it, and gains the pinned policy functions
        files[rel] = (files[rel] + "\n" if rel in files else "") + policy_fixture(rel)
    files.update(overrides)
    for rel, text in files.items():
        if text is None:
            continue
        p = os.path.join(d, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)


def _verdict(probs, fatal):
    return ["COULD NOT RUN: " + x for x in fatal] + probs


def self_test():
    global _read
    ok = True
    total = passed = 0

    def report(name, good, got):
        nonlocal ok, total, passed
        total += 1
        passed += bool(good)
        print("  SELF-TEST %-78s %s" % (name[:77] + ":", "ok" if good else "WRONG %s" % got))
        ok = ok and good

    for name, overrides, expect, _tag in fixtures():
        with tempfile.TemporaryDirectory() as d:
            _materialise(d, overrides)
            got = _verdict(*scan(d))
        good = (not got) if expect is None else any(expect in p for p in got)
        report(name, good, got)

    # (14) os.walk onerror: a subtree whose listing fails must not be skipped silently
    with tempfile.TemporaryDirectory() as d:
        _materialise(d, {})
        real = os.scandir

        def failing(path="."):
            if os.path.basename(os.fspath(path)) == "miner":
                raise PermissionError(13, "injected listing failure", os.fspath(path))
            return real(path)
        os.scandir = failing
        try:
            got = _verdict(*scan(d))
        finally:
            os.scandir = real
        report("os.walk error on a subtree -> COULD NOT RUN (S6-d)", any("os.walk" in p for p in got), got)
    # (14) a file that cannot be read
    with tempfile.TemporaryDirectory() as d:
        _materialise(d, {})
        real_read = _read

        def failing_read(path):
            if path.replace(chr(92), "/").endswith("consensus/pow.cpp"):
                raise OSError(5, "injected read failure")
            return real_read(path)
        _read = failing_read
        try:
            got = _verdict(*scan(d))
        finally:
            _read = real_read
        report("an unreadable file -> COULD NOT RUN (S6-d)", any("cannot read" in p for p in got), got)
    with tempfile.TemporaryDirectory() as d:
        got = _verdict(*scan(os.path.join(d, "no-such-src")))
        report("a missing src root -> COULD NOT RUN", any("COULD NOT RUN" in p for p in got), got)
    # (14) a symlinked directory (os.walk does not follow it) must not be skipped silently
    with tempfile.TemporaryDirectory() as d:
        _materialise(d, {})
        real_islink = os.path.islink
        os.path.islink = lambda p: os.path.basename(os.fspath(p)) == "dfmp" or real_islink(p)
        try:
            got = _verdict(*scan(d))
        finally:
            os.path.islink = real_islink
        report("a symlinked directory -> COULD NOT RUN (S6-d)", any("symlinked directory" in p for p in got), got)
    print("  SELF-TEST %d/%d verdicts right" % (passed, total))
    return 0 if ok else 2


def main():
    try:
        if "--self-test" in sys.argv:
            return self_test()
        repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        if "--root" in sys.argv:
            i = sys.argv.index("--root")
            if i + 1 >= len(sys.argv):
                print("===== activation-gate guard: COULD NOT RUN (--root needs a directory) =====")
                return 2
            repo = sys.argv[i + 1]
        problems, fatal = scan(os.path.join(repo, "src"))
        for p in fatal:
            print("  COULD NOT RUN: " + p)
        for p in problems:
            print("  " + p)
        if fatal:
            print("===== activation-gate guard: COULD NOT RUN (%d) =====" % len(fatal))
            return 2
        if problems:
            print("===== activation-gate guard: FAIL (%d) =====" % len(problems))
            return 1
        print("===== activation-gate guard: PASS =====")
        return 0
    except Exception as e:     # an instrument crash is never a verdict
        print("===== activation-gate guard: COULD NOT RUN (internal error: %r) =====" % (e,))
        return 2


if __name__ == "__main__":
    sys.exit(main())
