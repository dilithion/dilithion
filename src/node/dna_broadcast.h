// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license.
//
// The two pieces of the DNA broadcast that dilithion-node and dilv-node share and a test can
// reach without starting a node.
//
//   ForEachConnectedPeerSnapshot
//     GetNodes() returns one pin per node. The broadcast copies (id, nVersion, connected) for
//     every node into plain values, destroys the pin vector, and only then lets the caller build
//     and push a message per peer, by id. A pin is therefore never held while a message is built
//     or pushed. The callback is invoked after the pin vector is gone, which an arm checks by
//     reading the nodes' reference counts from inside the callback.
//
//   DnaPushIntervalSecs
//     The cadence of the periodic re-broadcast of our own DNA. Default 15 minutes. The variable
//     DILITHION_TEST_DNA_PUSH_SECS shortens it; it exists so a test run does not have to wait a
//     quarter of an hour, and is read once. The knob can only shorten
//     the interval (a larger value is ignored) and there is no floor: it is a test knob that only
//     changes this node's own send cadence, and each node program logs one INFO line at start-up
//     when the variable changes the interval.

#ifndef DILITHION_NODE_DNA_BROADCAST_H
#define DILITHION_NODE_DNA_BROADCAST_H

#include <cstdint>
#include <cstdlib>
#include <vector>

constexpr int64_t DNA_PUSH_DEFAULT_SECS = 15 * 60;

// Pure: the interval for a given value of the variable (nullptr = unset). An empty, non-numeric,
// zero or negative value falls back to the default. So does a value above the default (this
// includes an all-digit value too large for the parser, which saturates): the knob can only
// shorten the interval, and there is no floor.
inline int64_t ParseDnaPushSecs(const char* v) {
    if (!v || !*v) return DNA_PUSH_DEFAULT_SECS;
    char* end = nullptr;
    const long long s = std::strtoll(v, &end, 10);
    if (end == v || *end != '\0' || s <= 0 || s > DNA_PUSH_DEFAULT_SECS) return DNA_PUSH_DEFAULT_SECS;
    return static_cast<int64_t>(s);
}

// Read once, at first use.
inline int64_t DnaPushIntervalSecs() {
    // TEST-ONLY: DILITHION_TEST_DNA_PUSH_SECS shortens the cadence for test runs, after the
    // DILITHION_TEST_UNWIND precedent. Unset means 15 minutes.
    static const int64_t secs = ParseDnaPushSecs(std::getenv("DILITHION_TEST_DNA_PUSH_SECS"));
    return secs;
}

struct DnaPeerSnapshot {
    int id;
    int nVersion;
    bool connected;
};

// `conn` is a CConnman (or anything whose GetNodes() returns pins that read id, nVersion and
// IsConnected()). `fn(const DnaPeerSnapshot&)` is called once per connected node, in GetNodes order,
// after every pin has been released.
template <class Conn, class Fn>
void ForEachConnectedPeerSnapshot(Conn& conn, Fn&& fn) {
    std::vector<DnaPeerSnapshot> snap;
    {
        auto nodes = conn.GetNodes();
        snap.reserve(nodes.size());
        for (const auto& n : nodes) {
            if (!n) continue;
            snap.push_back({n->id, n->nVersion, n->IsConnected()});
        }
    }
    for (const DnaPeerSnapshot& s : snap) {
        if (!s.connected) continue;
        fn(s);
    }
}

#endif  // DILITHION_NODE_DNA_BROADCAST_H
