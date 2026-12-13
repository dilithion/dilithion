// Copyright (c) 2025-2026 The Dilithion Core developers
// Distributed under the MIT software license

#include <x402/x402_types.h>
#include <rpc/json_util.h>
#include <sstream>
#include <algorithm>

namespace x402 {

// Helper: escape a string for JSON
static std::string EscapeJSON(const std::string& s) {
    std::string result;
    result.reserve(s.size() + 10);
    for (char c : s) {
        switch (c) {
            case '"': result += "\\\""; break;
            case '\\': result += "\\\\"; break;
            case '\n': result += "\\n"; break;
            case '\r': result += "\\r"; break;
            case '\t': result += "\\t"; break;
            default: result += c; break;
        }
    }
    return result;
}

// Helper: extract a string value from JSON by key (simple parser, no nesting)
static bool ExtractString(const std::string& json, const std::string& key, std::string& value) {
    std::string search = "\"" + key + "\"";
    size_t pos = json.find(search);
    if (pos == std::string::npos) return false;

    size_t colon = json.find(':', pos + search.size());
    if (colon == std::string::npos) return false;

    size_t q1 = json.find('"', colon);
    if (q1 == std::string::npos) return false;

    size_t q2 = json.find('"', q1 + 1);
    if (q2 == std::string::npos) return false;

    value = json.substr(q1 + 1, q2 - q1 - 1);
    return true;
}

// Helper: extract an integer value from JSON by key
static bool ExtractInt(const std::string& json, const std::string& key, int64_t& value) {
    std::string search = "\"" + key + "\"";
    size_t pos = json.find(search);
    if (pos == std::string::npos) return false;

    size_t colon = json.find(':', pos + search.size());
    if (colon == std::string::npos) return false;

    // Skip whitespace
    size_t numStart = json.find_first_not_of(" \t\n\r", colon + 1);
    if (numStart == std::string::npos) return false;

    try {
        value = std::stoll(json.substr(numStart)); // amount-guard: not-an-amount: integer fields (version, timeout); the amount is read by value in PaymentRequired::FromJSON
        return true;
    } catch (...) {
        return false;
    }
}

// --- PaymentRequired ---

std::string PaymentRequired::ToJSON() const {
    std::ostringstream oss;
    oss << "{";
    oss << "\"version\":" << version << ",";
    oss << "\"error\":\"" << EscapeJSON(error) << "\",";
    oss << "\"resource\":{";
    oss << "\"url\":\"" << EscapeJSON(resource.url) << "\",";
    oss << "\"description\":\"" << EscapeJSON(resource.description) << "\",";
    oss << "\"mimeType\":\"" << EscapeJSON(resource.mimeType) << "\"";
    oss << "},";
    oss << "\"accepts\":[";
    for (size_t i = 0; i < accepts.size(); i++) {
        if (i > 0) oss << ",";
        const auto& a = accepts[i];
        oss << "{";
        oss << "\"scheme\":\"" << EscapeJSON(a.scheme) << "\",";
        oss << "\"network\":\"" << EscapeJSON(a.network) << "\",";
        oss << "\"asset\":\"" << EscapeJSON(a.asset) << "\",";
        oss << "\"amount\":" << a.amount << ",";
        oss << "\"recipient\":\"" << EscapeJSON(a.recipient) << "\",";
        oss << "\"timeout\":" << a.timeout;
        oss << "}";
    }
    oss << "]";
    oss << "}";
    return oss.str();
}

bool PaymentRequired::FromJSON(const std::string& json, PaymentRequired& out, std::string& error) {
    // The text must be valid JSON. Every field of the first accepts entry (scheme, network,
    // asset, amount, recipient, timeout) is read by value from accepts[0], and a field that
    // appears more than once in accepts[0] is refused. The version, error and resource
    // fields are the simple top-level text scan below.
    nlohmann::json doc;
    try {
        doc = nlohmann::json::parse(json);
    } catch (const nlohmann::json::exception&) {
        // parse_error for bad syntax, out_of_range for a number token past the double range
        error = "Invalid JSON";
        return false;
    }
    if (!doc.is_object()) {
        error = "Root is not an object";
        return false;
    }
    for (const char* key : {"scheme", "network", "asset", "amount", "recipient", "timeout"}) {
        size_t n = 0;
        RPCUtil::CountMembersAtPath(json, {"accepts", "0"}, key, n);
        if (n > 1) {
            error = std::string("More than one ") + key + " in accepts[0]";
            return false;
        }
    }

    int64_t ver;
    if (!ExtractInt(json, "version", ver)) {
        error = "Missing version field";
        return false;
    }
    out.version = static_cast<int>(ver);
    ExtractString(json, "error", out.error);

    // Parse resource (simplified: just extract top-level fields)
    ExtractString(json, "url", out.resource.url);
    ExtractString(json, "description", out.resource.description);
    ExtractString(json, "mimeType", out.resource.mimeType);

    // Parse accepts array (first entry only), every field by value
    out.accepts.clear();
    if (!doc.contains("accepts")) {
        error = "Missing accepts";
        return false;
    }
    const nlohmann::json& accepts = doc["accepts"];
    if (!accepts.is_array() || accepts.empty() || !accepts[0].is_object()) {
        error = "Missing amount in accepts[0]";
        return false;
    }
    const nlohmann::json& entry = accepts[0];
    auto text = [&](const char* key, std::string& dst) {
        if (entry.contains(key) && entry[key].is_string()) {
            dst = entry[key].get<std::string>();
            return true;
        }
        return false;
    };
    PaymentOption opt;
    if (!text("scheme", opt.scheme)) {
        error = "Missing scheme in accepts[0]";
        return false;
    }
    if (!text("network", opt.network)) {
        error = "Missing network in accepts[0]";
        return false;
    }
    text("asset", opt.asset);
    opt.amount = 0;
    opt.timeout = 0;
    if (!entry.contains("amount")) {
        error = "Missing amount in accepts[0]";
        return false;
    }
    try {
        opt.amount = RPCUtil::IonsFromJson(entry["amount"], "amount");
    } catch (const std::runtime_error& e) {
        error = e.what();
        return false;
    }
    text("recipient", opt.recipient);
    if (entry.contains("timeout") && entry["timeout"].is_number_integer()) {
        opt.timeout = entry["timeout"].get<int64_t>();
    }
    out.accepts.push_back(opt);

    return true;
}

// --- PaymentPayload ---

std::string PaymentPayload::ToJSON() const {
    std::ostringstream oss;
    oss << "{";
    oss << "\"version\":" << version << ",";
    oss << "\"scheme\":\"" << EscapeJSON(scheme) << "\",";
    oss << "\"network\":\"" << EscapeJSON(network) << "\",";
    oss << "\"resource\":\"" << EscapeJSON(resource) << "\",";
    oss << "\"rawTransaction\":\"" << EscapeJSON(rawTransaction) << "\",";
    oss << "\"payerAddress\":\"" << EscapeJSON(payerAddress) << "\"";
    oss << "}";
    return oss.str();
}

bool PaymentPayload::FromJSON(const std::string& json, PaymentPayload& out, std::string& error) {
    int64_t ver;
    if (!ExtractInt(json, "version", ver)) {
        error = "Missing version field";
        return false;
    }
    out.version = static_cast<int>(ver);

    if (!ExtractString(json, "rawTransaction", out.rawTransaction)) {
        error = "Missing rawTransaction field";
        return false;
    }

    ExtractString(json, "scheme", out.scheme);
    ExtractString(json, "network", out.network);
    ExtractString(json, "resource", out.resource);
    ExtractString(json, "payerAddress", out.payerAddress);
    return true;
}

// --- VerifyResult ---

std::string VerifyResult::ToJSON() const {
    std::ostringstream oss;
    oss << "{";
    oss << "\"valid\":" << (valid ? "true" : "false") << ",";
    oss << "\"reason\":\"" << EscapeJSON(reason) << "\",";
    oss << "\"payerAddress\":\"" << EscapeJSON(payerAddress) << "\",";
    oss << "\"amount\":" << amount;
    oss << "}";
    return oss.str();
}

// --- SettlementResult ---

std::string SettlementResult::ToJSON() const {
    std::ostringstream oss;
    oss << "{";
    oss << "\"success\":" << (success ? "true" : "false") << ",";
    oss << "\"error\":\"" << EscapeJSON(error) << "\",";
    oss << "\"txHash\":\"" << EscapeJSON(txHash) << "\",";
    oss << "\"payerAddress\":\"" << EscapeJSON(payerAddress) << "\",";
    oss << "\"network\":\"" << EscapeJSON(network) << "\",";
    oss << "\"confirmations\":" << confirmations;
    oss << "}";
    return oss.str();
}

// --- FacilitatorInfo ---

std::string FacilitatorInfo::ToJSON() const {
    std::ostringstream oss;
    oss << "{";
    oss << "\"version\":\"" << EscapeJSON(version) << "\",";
    oss << "\"schemes\":[";
    for (size_t i = 0; i < schemes.size(); i++) {
        if (i > 0) oss << ",";
        oss << "\"" << EscapeJSON(schemes[i]) << "\"";
    }
    oss << "],";
    oss << "\"networks\":[";
    for (size_t i = 0; i < networks.size(); i++) {
        if (i > 0) oss << ",";
        oss << "\"" << EscapeJSON(networks[i]) << "\"";
    }
    oss << "],";
    oss << "\"assets\":[";
    for (size_t i = 0; i < assets.size(); i++) {
        if (i > 0) oss << ",";
        oss << "\"" << EscapeJSON(assets[i]) << "\"";
    }
    oss << "],";
    oss << "\"micropaymentThreshold\":" << micropaymentThreshold << ",";
    oss << "\"vmaEnabled\":" << (vmaEnabled ? "true" : "false");
    oss << "}";
    return oss.str();
}

} // namespace x402
