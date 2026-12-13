// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_RPC_CSRF_HEADER_H
#define DILITHION_RPC_CSRF_HEADER_H

#include <string>

// ----------------------------------------------------------------------------
// CSRF protection: presence check for the X-Dilithion-RPC header.
//
// Intentionally dependency-free (only <string>) so it can be unit-tested
// WITHOUT linking the full node (which needs depends/{libzmq,randomx,chiavdf}),
// mirroring rpc/host_validator.h. server.cpp wires this into the HTTP request
// path; the security logic lives here as a single source of truth.
//
// BACKGROUND:
//   Browsers refuse to attach custom headers to simple cross-origin requests,
//   so requiring one is a lightweight CSRF defense for the JSON-RPC API.
//   Two requirements apply:
//     1. The header must be matched in the header block only, never in the
//        request body.
//     2. (case-sensitivity) Matching must be case-insensitive. An earlier
//        form tried an exact-case match, then a
//        single hardcoded lowercase variant. HTTP header field names are
//        case-insensitive (RFC 9110 SS5.1); any client library that
//        normalizes case differently (e.g. Python's urllib title-cases to
//        "X-Dilithion-Rpc") was rejected.
//   HasCSRFHeader() enforces both: it scans ONLY the header block (the portion
//   of the request before the first blank line) and matches the header name
//   case-insensitively against "x-dilithion-rpc".
// ----------------------------------------------------------------------------

namespace rpc {

/**
 * Does the HEADER BLOCK of a raw HTTP request carry a line named
 * X-Dilithion-RPC (case-insensitive)? The request body is never inspected.
 *
 * Invariant: HasCSRFHeader(request) == true iff there exists a header line
 * whose name equals "X-Dilithion-RPC" case-insensitively. The header's
 * value is not validated — presence of the name is sufficient, matching the
 * documented client contract ("Include 'X-Dilithion-RPC: 1' in request").
 *
 * @param request Raw HTTP request text (request line + headers + optional
 *                blank line + body), as read off the socket.
 * @return true if a case-insensitive X-Dilithion-RPC header line is present
 *         in the header block.
 */
bool HasCSRFHeader(const std::string& request);

}  // namespace rpc

#endif  // DILITHION_RPC_CSRF_HEADER_H
