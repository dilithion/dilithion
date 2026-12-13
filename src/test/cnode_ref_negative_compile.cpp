// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// cnode_ref_negative_compile -- the pinned lookups must not hand out a raw CNode*.
//
// NOT part of any binary. scripts/check-cnode-ref-negative-compile.sh compiles this
// file once per arm (-fsyntax-only, the project's own flags and include paths):
//
//   ARM_POSITIVE     the handle used the allowed way. MUST compile. It proves a
//                    forbidden arm fails because of the conversion it makes, not
//                    because of a broken include path or flag.
//   ARM_GETNODE      CNode* p = CConnman::GetNode(id);       MUST NOT compile
//   ARM_GETNODES     CNode* p = CConnman::GetNodes()[0];     MUST NOT compile
//   ARM_CONNECTNODE  CNode* p = CConnman::ConnectNode(addr); MUST NOT compile
//   ARM_COPY         a copy of a CNodeRef.                   MUST NOT compile
//   ARM_TEMP_ARROW   int v = c.GetNode(1)->id;               MUST NOT compile (deleted ->)
//   ARM_TEMP_STAR    CNode& r = *c.GetNode(1);               MUST NOT compile (deleted *)
//   ARM_PM_GETNODE   CNode* p = pm.GetNode(1);               MUST NOT compile (CPeerManager)
//
// Mirrors Bitcoin Core, which refuses to compile a raw CNode* held past its pin.
// The script also checks the compiler's message names the expected reason (no
// conversion to CNode*, or a deleted copy), so an unrelated error cannot pass.
//
// The positive arm uses `auto` and no CNodeRef name, so on a tree whose lookups
// still return a raw CNode* it compiles and the forbidden arms compile too: the
// script fails on that tree, which is what it is for.

#include <net/connman.h>
#include <net/node.h>
#include <net/peers.h>
#include <net/protocol.h>

#include <utility>
#include <vector>

#if !defined(ARM_POSITIVE) && !defined(ARM_GETNODE) && !defined(ARM_GETNODES) && \
    !defined(ARM_CONNECTNODE) && !defined(ARM_COPY) && !defined(ARM_TEMP_ARROW) && \
    !defined(ARM_TEMP_STAR) && !defined(ARM_PM_GETNODE)
#error "define exactly one arm (ARM_POSITIVE, ARM_GETNODE, ... see the list above)"
#endif

int NegativeCompileProbe(CConnman& c, CPeerManager& pm) {
    int sink = 0;
#if defined(ARM_POSITIVE)
    auto one = c.GetNode(1);
    if (one) sink += one->id;
    auto all = c.GetNodes();
    for (auto& n : all) sink += n->id;
    if (!all.empty()) sink += all[0]->id;
    auto conn = c.ConnectNode(NetProtocol::CAddress());
    if (conn) sink += (*conn).id;
    auto moved = std::move(one);  // a move is allowed
    if (moved) sink += moved->id;
    auto pmone = pm.GetNode(1);  // a CPeerManager handle, used the allowed way
    if (pmone) sink += pmone->id;
    if (pmone) sink += (*pmone).id;
#elif defined(ARM_GETNODE)
    CNode* p = c.GetNode(1);
    sink += p->id;
#elif defined(ARM_GETNODES)
    CNode* p = c.GetNodes()[0];
    sink += p->id;
#elif defined(ARM_CONNECTNODE)
    CNode* p = c.ConnectNode(NetProtocol::CAddress());
    sink += p->id;
#elif defined(ARM_COPY)
    auto one = c.GetNode(1);
    CNodeRef copy = one;
    sink += copy->id;
#elif defined(ARM_TEMP_ARROW)
    int v = c.GetNode(1)->id;
    sink += v;
#elif defined(ARM_TEMP_STAR)
    CNode& r = *c.GetNode(1);
    sink += r.id;
#elif defined(ARM_PM_GETNODE)
    CNode* p = pm.GetNode(1);
    sink += p->id;
#endif
    return sink;
}
