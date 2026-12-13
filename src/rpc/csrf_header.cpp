// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

#include <rpc/csrf_header.h>

#include <cctype>

namespace rpc {

bool HasCSRFHeader(const std::string& request) {
    static const std::string kHeaderNameLower = "x-dilithion-rpc";

    // The header block ends at the first blank line. Wire traffic always
    // uses CRLF CRLF; tolerate a bare LF LF too (some in-tree test fixtures
    // build requests without full CRLF line endings).
    size_t headerBlockEnd = request.find("\r\n\r\n");
    if (headerBlockEnd == std::string::npos) {
        headerBlockEnd = request.find("\n\n");
    }
    const std::string headerBlock = (headerBlockEnd == std::string::npos)
        ? request
        : request.substr(0, headerBlockEnd);

    size_t lineStart = 0;
    while (lineStart < headerBlock.size()) {
        size_t lineEnd = headerBlock.find('\n', lineStart);
        if (lineEnd == std::string::npos) {
            lineEnd = headerBlock.size();
        }
        size_t lineLen = lineEnd - lineStart;
        if (lineLen > 0 && headerBlock[lineStart + lineLen - 1] == '\r') {
            lineLen--;  // strip trailing CR
        }

        // A header line is "name:value"; the colon must fall within THIS
        // line, not a later one (find() alone would happily match a colon
        // belonging to the next line when this line has none — e.g. the
        // "METHOD /path HTTP/1.1" request line itself has no colon).
        size_t colonPos = headerBlock.find(':', lineStart);
        if (colonPos != std::string::npos && colonPos < lineStart + lineLen) {
            size_t nameLen = colonPos - lineStart;
            if (nameLen == kHeaderNameLower.size()) {
                bool nameMatches = true;
                for (size_t i = 0; i < nameLen; i++) {
                    unsigned char c = static_cast<unsigned char>(headerBlock[lineStart + i]);
                    if (std::tolower(c) != static_cast<unsigned char>(kHeaderNameLower[i])) {
                        nameMatches = false;
                        break;
                    }
                }
                if (nameMatches) {
                    return true;  // presence is sufficient; value is not validated
                }
            }
        }

        lineStart = lineEnd + 1;
    }
    return false;
}

}  // namespace rpc
