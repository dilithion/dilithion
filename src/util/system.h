// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_UTIL_SYSTEM_H
#define DILITHION_UTIL_SYSTEM_H

#include <string>
#include <core/chainparams.h>

/**
 * Get the default data directory for Dilithion
 *
 * Returns:
 * - Windows: %USERPROFILE%\.dilithion
 * - Linux/Mac: ~/.dilithion
 *
 * Can be overridden with DILITHION_DATADIR environment variable
 */
std::string GetDataDir();

/**
 * Get the default data directory for a specific network
 *
 * @param testnet If true, returns testnet data directory
 * Returns:
 * - Mainnet: ~/.dilithion
 * - Testnet: ~/.dilithion-testnet
 */
std::string GetDataDir(bool testnet);

/**
 * Get the default data directory for a specific network type
 *
 * @param network Network type (MAINNET, TESTNET, or DILV)
 * Returns:
 * - MAINNET: ~/.dilithion
 * - TESTNET: ~/.dilithion-testnet
 * - DILV:    ~/.dilv
 */
std::string GetDataDir(Dilithion::Network network);

/**
 * Ensure data directory exists, creating it if necessary
 *
 * @param path Directory path to create
 * @return true if directory exists or was created successfully
 */
bool EnsureDataDirExists(const std::string& path);

/**
 * PERSIST-004 FIX: Atomically create a file with exclusive access
 *
 * Uses O_CREAT | O_EXCL on POSIX or CREATE_NEW on Windows to prevent TOCTOU races.
 * This ensures only ONE process can successfully create the file.
 *
 * @param file_path Path to file to create
 * @return true if file was created successfully (this process won the race)
 * @return false if file already exists (another process won the race)
 *
 * Use case: Preventing race conditions in first-run wallet initialization
 *
 * Example:
 *   if (AtomicCreateFile(sentinel_path)) {
 *       // This process won - safe to create wallet
 *   } else {
 *       // Another process is creating wallet - abort
 *   }
 */
bool AtomicCreateFile(const std::string& file_path);

/**
 * Terminate the process when an allocation fails, instead of throwing
 * std::bad_alloc.
 *
 * Port of Bitcoin Core's `new_handler_terminate` (src/init.cpp, installed with
 * `std::set_new_handler` in basic setup). Core's reason, which applies here
 * unchanged: a node updates its state in several steps, and a bad_alloc thrown
 * half way through can leave that state half updated. Ending the process on
 * allocation failure means no `catch (...)` ever runs with the allocator
 * exhausted, so no rollback has to allocate in order to undo work.
 *
 * The handler writes one line to stderr without allocating, then calls
 * std::terminate(). It does not use the logger: the logger takes its own mutex
 * and allocates, and an allocation failure can occur while that mutex is held.
 *
 * Call it once, early in main(), before any worker thread starts. Do not
 * call it from unit-test binaries: tests inject std::bad_alloc on purpose and
 * need the exception to propagate.
 */
void InstallNewHandlerTerminate();

#endif // DILITHION_UTIL_SYSTEM_H
