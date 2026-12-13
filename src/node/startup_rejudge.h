// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// HOSTLOOP C5: the startup re-judgement of a stamped child of the active tip.
//
// A node that ran an earlier release can hold a block stamped BLOCK_FAILED_VALID on disk whose parent is now the
// active tip. The rules that stamped it may not be the rules this release applies, and no path lets a stamped block
// reach ConnectTip, so the node stays at the tip for ever. RejudgeStampedTipChildren runs ONCE, on the main thread,
// before the network starts (nothing else can move the chain while it runs), and gives each such child one full
// connect under the current rules: it connects, or it is stamped again. Anything else is undone at once.
//
// This header is the interface only. The behaviour is specified in the HOSTLOOP contract, section 2.3.
#ifndef DILITHION_NODE_STARTUP_REJUDGE_H
#define DILITHION_NODE_STARTUP_REJUDGE_H

#include <uint256.h>

#include <functional>
#include <utility>
#include <vector>

class CBlock;
class CBlockIndex;
class CBlockchainDB;
class CChainState;
struct NodeContext;

// Bounds (sec 2.3.2): at most kMaxRounds rounds per start, at most kMaxSiblings candidates judged per round.
constexpr int kStartupRejudgeMaxRounds = 8;
constexpr int kStartupRejudgeMaxSiblings = 4;

// Every line the step prints carries this tag, so a log reader and the tests find them with one needle. Two forms
// are fixed: the one summary line per call begins "[StartupRejudge] summary", and a line that reports a fault the
// operator should see begins "[StartupRejudge] CRITICAL" and names the block hash (first 16 hex digits or more).
constexpr const char* kStartupRejudgeLineTag = "[StartupRejudge]";

// What became of one candidate the step looked at.
enum class RejudgeOutcome {
    CONNECTED,       // the full connect accepted it: it is the tip
    RESTAMPED,       // the full connect refused it and persisted its stamp again
    NO_VERDICT,      // not a block verdict (a node fault or a node policy refusal): the stamp was written back and the step ended
    PERSIST_FAILED,  // the clear could not be persisted: the stamp was kept and the next candidate was judged
    LEFT_STAMPED,    // not cleared: a sibling connected first, or the sibling bound was reached
    BYTES_ABSENT,    // not cleared: the block's bytes are not stored
    EVICTED,         // the stored body did not commit to its header: ProcessNewBlock dropped the bytes and the block is fetched again when a peer offers it; no stamp is written back
};
const char* RejudgeOutcomeName(RejudgeOutcome o);

struct RejudgeEntry {
    uint256 hash;
    RejudgeOutcome outcome{RejudgeOutcome::NO_VERDICT};
};

struct StartupRejudgeReport {
    int rounds{0};
    int connected{0};
    int restamped{0};
    int no_verdict{0};
    int writeback{0};          // a cleared block put back in memory and on disk
    int writeback_failed{0};   // the write-back could not be persisted
    int persist_failed{0};
    int bytes_absent{0};
    int evicted{0};            // stored body failed its own header commitment; bytes dropped, nothing written back
    int left_stamped{0};
    int skipped{0};            // 1: the step did not run: the block validation queue was not empty at entry
    int busy{0};               // candidates that found the queue busy after the re-feed (nothing unsafe is written)
    std::vector<RejudgeEntry> entries;   // each judged or named hash, in the order the step reached it
};

// The step. `cs` is g_chainstate in both mains (ProcessNewBlock activates g_chainstate, so the tip reads, the clear
// and the judge act on one object). Startup continues whatever the outcome.
StartupRejudgeReport RejudgeStampedTipChildren(NodeContext& ctx, CBlockchainDB& db, CChainState& cs);

// Test seams. Declared here and DEFINED only in the DILITHION_TEST_HOOKS recompile of startup_rejudge.cpp
// (Makefile TEST_HOOKS_STARTUP_REJUDGE_OBJ), so linking a caller against the production object is an
// undefined-reference error and `make check-no-test-hooks` finds the symbol in a production binary.
struct StartupRejudgeSeams {
    // The write-back's batch writer. Empty: db.WriteBlockIndexBatch.
    std::function<bool(const std::vector<std::pair<uint256, const CBlockIndex*>>&)> writeBatch;
    // The read of a candidate's bytes after the clear. Empty: db.ReadBlock.
    std::function<bool(const uint256&, CBlock&)> readBlock;
};
void SetStartupRejudgeSeamsForTest(StartupRejudgeSeams seams);

#endif  // DILITHION_NODE_STARTUP_REJUDGE_H
