// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license.
//
// The GETHEADERS reply, shared by dilithion-node and dilv-node.
//
// The reply is the active chain (the chain of pTip) after the common block with the peer, at most
// maxHeaders headers, in ascending height order. It is produced by two descents from the tip
// rather than one ancestor lookup per header: with the skip pointers unset, an ancestor lookup is
// a linear walk, and a reply of 2,000 headers to a start far below the tip cost one walk per
// header (about 4.5 x 10^8 steps at 224,000 blocks down). Two descents cost about 4.5 x 10^5.
//
//   Resolve: one descent from the tip to the start's height. If the block found there is the
//   start, the start is on the active chain and the base is its height. Otherwise the start
//   cursor and the active cursor descend together until their hashes match: that height is the
//   fork point, and the base. A parentless entry ends either descent; the base is then the
//   height reached.
//
//   Collect: one descent from the tip to base + 1, keeping the lowest maxHeaders entries, then
//   copying them in ascending order. On the active chain only, collection stops after the header
//   whose hash equals a non-null hashStop. On a fork, hashStop is ignored.
//
// Reads only. Takes no lock and writes nothing: the walk reads entries through pointers it was
// handed, exactly as the code it replaces did. The links it follows are written once.
//
// GetHeadersReplyStats is a counter behind a null check; production passes nullptr.

#ifndef DILITHION_NODE_GETHEADERS_REPLY_H
#define DILITHION_NODE_GETHEADERS_REPLY_H

#include <consensus/params.h>
#include <net/node.h>
#include <node/block_index.h>
#include <primitives/block.h>

#include <cstddef>
#include <cstdint>
#include <deque>
#include <vector>

struct GetHeadersReplyStats {
    size_t pprev_hops = 0;
    size_t get_ancestor_calls = 0;  // unused since the two-descent walk; kept for the cost tests
};

namespace getheaders_reply_detail {

// The only place the parent link is read. Counts the hop when stats is set.
inline const CBlockIndex* PrevHop(const CBlockIndex* p, GetHeadersReplyStats* stats)
{
    if (stats) ++(*stats).pprev_hops;
    return p->pprev;
}

}  // namespace getheaders_reply_detail

// Resolve the base of the reply for a start block. Returns the base height F (the reply covers
// heights F+1 and above), or -1 when the reply is empty by rule: a null tip or start, a start at
// or above the tip's height that gives nothing to send, or a start on the active chain at the
// tip. *onChain (if given) is set true when the start is on the active chain.
inline int ResolveGetHeadersBaseEx(const CBlockIndex* pTip, const CBlockIndex* pStart,
                                   GetHeadersReplyStats* stats, bool* onChain)
{
    using getheaders_reply_detail::PrevHop;
    if (onChain) *onChain = false;
    if (!pTip || !pStart) return -1;

    const int tipHeight = pTip->nHeight;
    const int startHeight = pStart->nHeight;
    // A start above the tip's height is not on the active chain and gives nothing to send.
    if (startHeight > tipHeight) return -1;

    // First descent: the active entry at the start's height.
    const CBlockIndex* a = pTip;
    while (a && a->nHeight > startHeight) a = PrevHop(a, stats);

    if (!a || a->GetBlockHash() == pStart->GetBlockHash()) {
        // On the active chain (or the active chain ends above the start: treated alike).
        if (onChain) *onChain = true;
        return (startHeight >= tipHeight) ? -1 : startHeight;
    }

    // Fork: descend the start and the active chain together to the fork point.
    const CBlockIndex* b = pStart;
    int forkHeight = startHeight;
    while (forkHeight > 0) {
        const CBlockIndex* nb = PrevHop(b, stats);
        if (!nb) break;
        b = nb;
        --forkHeight;
        if (a) a = PrevHop(a, stats);
        if (a && a->GetBlockHash() == b->GetBlockHash()) break;
    }
    return forkHeight;
}

inline int ResolveGetHeadersBase(const CBlockIndex* pTip, const CBlockIndex* pStart, GetHeadersReplyStats* stats)
{
    return ResolveGetHeadersBaseEx(pTip, pStart, stats, nullptr);
}

// Collect the reply for a base already resolved by the caller.
inline std::vector<CBlockHeader> CollectGetHeadersReplyFrom(const CBlockIndex* pTip, int base,
                                                            const uint256& hashStop, bool onChain,
                                                            size_t maxHeaders, GetHeadersReplyStats* stats)
{
    using getheaders_reply_detail::PrevHop;
    std::vector<CBlockHeader> headers;
    if (!pTip || base < 0 || maxHeaders == 0 || base >= pTip->nHeight) return headers;

    // One descent from the tip to base + 1; the lowest maxHeaders entries are kept.
    std::deque<const CBlockIndex*> window;
    for (const CBlockIndex* p = pTip; p && p->nHeight > base; p = PrevHop(p, stats)) {
        window.push_front(p);
        if (window.size() > maxHeaders) window.pop_back();
    }

    headers.reserve(window.size());
    for (const CBlockIndex* p : window) {
        headers.push_back(p->header);
        // On the active chain only: stop after the stop hash.
        if (onChain && !hashStop.IsNull() && p->GetBlockHash() == hashStop) break;
    }
    return headers;
}

inline std::vector<CBlockHeader> CollectGetHeadersReply(const CBlockIndex* pTip, const CBlockIndex* pStart,
                                                        const uint256& hashStop, size_t maxHeaders,
                                                        GetHeadersReplyStats* stats)
{
    bool onChain = false;
    const int base = ResolveGetHeadersBaseEx(pTip, pStart, stats, &onChain);
    return CollectGetHeadersReplyFrom(pTip, base, hashStop, onChain, maxHeaders, stats);
}

// Serve one GETHEADERS request: resolve the base, ask the brake, and on admission collect the
// reply and hand it to send. Returns false when the brake refused the request: nothing was sent.
// A request that is empty by rule gets one empty reply and does not touch the brake. The reply is
// collected from the base already resolved (no second resolve). send is called at most once.
template <class Send>
bool ServeGetHeaders(const CBlockIndex* pTip, const CBlockIndex* pStart, const uint256& hashStop,
                     GetHeadersBrake& brake, int64_t now, Send&& send, GetHeadersReplyStats* stats)
{
    bool onChain = false;
    const int base = ResolveGetHeadersBaseEx(pTip, pStart, stats, &onChain);
    if (base < 0) {
        send(std::vector<CBlockHeader>());
        return true;
    }
    if (!brake.Admit(base, pTip->nHeight, now)) return false;
    send(CollectGetHeadersReplyFrom(pTip, base, hashStop, onChain, Consensus::MAX_HEADERS_RESULTS, stats));
    return true;
}

#endif // DILITHION_NODE_GETHEADERS_REPLY_H
