// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_VERSION_H
#define DILITHION_VERSION_H

// Version is managed by git tags - don't hardcode here
// Use GetVersionString() which reads from git or falls back to build date

#include <string>

/**
 * Get the version string the Makefile stamped from `git describe`.
 * Returns "vX.Y.Z" ONLY for a build of that tagged commit; otherwise
 * "vX.Y.Z-N-g<sha>" (N commits past the nearest v* tag), with "-dirty"
 * appended for an uncommitted tree, or "dev-<sha>" / "dev" when no tag or
 * no git is reachable. A release binary must therefore report the bare tag.
 */
std::string GetVersionString();

/**
 * Get full version info for display
 * Returns: "Dilithion Node vX.Y.Z" or "Dilithion Node (dev build)"
 */
std::string GetFullVersionString();

#endif // DILITHION_VERSION_H
