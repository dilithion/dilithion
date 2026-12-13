// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// Test-only helpers for suites that assert a property of the node glue SOURCE
// (e.g. "both binaries dispatch on the same decision arms"). Header-only, no
// state. A scan reads code with comments removed so prose never satisfies or
// breaks an assertion.

#ifndef DILITHION_TEST_SOURCE_SCAN_HELPERS_H
#define DILITHION_TEST_SOURCE_SCAN_HELPERS_H

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <string>

namespace SourceScan {

// Locate the repo's src/ directory. DILITHION_SRC_ROOT wins; otherwise walk up
// from the CWD looking for src/node/dilithion-node.cpp. Throws (the test FAILS,
// it never silently skips) when not found.
inline std::string FindSrcDir() {
    namespace fs = std::filesystem;
    if (const char* env = std::getenv("DILITHION_SRC_ROOT")) {
        fs::path p = fs::path(env) / "src";
        if (fs::is_directory(p)) return p.string();
        throw std::runtime_error("DILITHION_SRC_ROOT set but has no src/: " + std::string(env));
    }
    fs::path dir = fs::current_path();
    for (int i = 0; i < 8; i++) {
        if (fs::is_regular_file(dir / "src" / "node" / "dilithion-node.cpp")) {
            return (dir / "src").string();
        }
        if (!dir.has_parent_path() || dir.parent_path() == dir) break;
        dir = dir.parent_path();
    }
    throw std::runtime_error(
        "could not locate the repo src/ directory from CWD; run from the repo root "
        "or set DILITHION_SRC_ROOT");
}

inline std::string ReadFile(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) throw std::runtime_error("cannot open source file: " + path);
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

// Remove // and /* */ comments. String literals are tracked so a "//" inside a
// literal is kept.
inline std::string StripComments(const std::string& src) {
    std::string out;
    out.reserve(src.size());
    for (size_t i = 0; i < src.size();) {
        char c = src[i];
        if (c == '"' || c == '\'') {
            char q = c;
            out += c;
            ++i;
            while (i < src.size() && src[i] != q) {
                if (src[i] == '\\' && i + 1 < src.size()) out += src[i++];
                out += src[i++];
            }
            if (i < src.size()) out += src[i++];
        } else if (c == '/' && i + 1 < src.size() && src[i + 1] == '/') {
            while (i < src.size() && src[i] != '\n') ++i;
        } else if (c == '/' && i + 1 < src.size() && src[i + 1] == '*') {
            i += 2;
            while (i + 1 < src.size() && !(src[i] == '*' && src[i + 1] == '/')) ++i;
            i += 2;
        } else {
            out += src[i++];
        }
    }
    return out;
}

inline size_t CountOf(const std::string& hay, const std::string& needle) {
    size_t n = 0;
    for (size_t p = hay.find(needle); p != std::string::npos; p = hay.find(needle, p + needle.size())) ++n;
    return n;
}

// Code (comments stripped) of a node binary's source: "dilithion-node.cpp" or "dilv-node.cpp".
inline std::string NodeCode(const std::string& file) {
    return StripComments(ReadFile(FindSrcDir() + "/node/" + file));
}

} // namespace SourceScan

#endif // DILITHION_TEST_SOURCE_SCAN_HELPERS_H
