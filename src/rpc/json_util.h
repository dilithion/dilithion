// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_RPC_JSON_UTIL_H
#define DILITHION_RPC_JSON_UTIL_H

#include <3rdparty/json.hpp>
#include <amount.h>
#include <util/moneystr.h>
#include <cmath>
#include <cstdint>
#include <string>
#include <vector>
#include <stdexcept>

/**
 * RPC-007 FIX: Type-safe JSON parameter extraction utilities
 *
 * Replaces manual string parsing with proper JSON library (nlohmann/json)
 *
 * Benefits:
 * - Type safety: Automatic type conversion with validation
 * - Error handling: Clear error messages for missing/invalid params
 * - Security: No manual bounds checking needed
 * - Maintainability: Standard JSON API vs. custom substr() logic
 */

using json = nlohmann::json;

namespace RPCUtil {

/**
 * Get required string parameter from JSON object
 * Throws std::runtime_error if parameter is missing or wrong type
 */
inline std::string GetRequiredString(const json& params, const std::string& key) {
    if (!params.contains(key)) {
        throw std::runtime_error("Missing required parameter: " + key);
    }

    if (!params[key].is_string()) {
        throw std::runtime_error("Parameter '" + key + "' must be a string");
    }

    return params[key].get<std::string>();
}

/**
 * Get optional string parameter with default value
 */
inline std::string GetOptionalString(const json& params, const std::string& key,
                                     const std::string& default_value = "") {
    if (!params.contains(key)) {
        return default_value;
    }

    if (!params[key].is_string()) {
        throw std::runtime_error("Parameter '" + key + "' must be a string");
    }

    return params[key].get<std::string>();
}

/**
 * Get required int64_t parameter from JSON object
 */
inline int64_t GetRequiredInt64(const json& params, const std::string& key,
                                int64_t min_val = INT64_MIN, int64_t max_val = INT64_MAX) {
    if (!params.contains(key)) {
        throw std::runtime_error("Missing required parameter: " + key);
    }

    if (!params[key].is_number_integer()) {
        throw std::runtime_error("Parameter '" + key + "' must be an integer");
    }

    int64_t value = params[key].get<int64_t>();

    if (value < min_val || value > max_val) {
        throw std::runtime_error("Parameter '" + key + "' out of valid range [" +
                                std::to_string(min_val) + ", " +
                                std::to_string(max_val) + "]");
    }

    return value;
}

/**
 * Get optional int64_t parameter with default value
 */
inline int64_t GetOptionalInt64(const json& params, const std::string& key,
                                int64_t default_value = 0,
                                int64_t min_val = INT64_MIN, int64_t max_val = INT64_MAX) {
    if (!params.contains(key)) {
        return default_value;
    }

    if (!params[key].is_number_integer()) {
        throw std::runtime_error("Parameter '" + key + "' must be an integer");
    }

    int64_t value = params[key].get<int64_t>();

    if (value < min_val || value > max_val) {
        throw std::runtime_error("Parameter '" + key + "' out of valid range [" +
                                std::to_string(min_val) + ", " +
                                std::to_string(max_val) + "]");
    }

    return value;
}

/**
 * Get required uint32_t parameter from JSON object
 */
inline uint32_t GetRequiredUInt32(const json& params, const std::string& key,
                                  uint32_t min_val = 0, uint32_t max_val = UINT32_MAX) {
    if (!params.contains(key)) {
        throw std::runtime_error("Missing required parameter: " + key);
    }

    if (!params[key].is_number_unsigned()) {
        throw std::runtime_error("Parameter '" + key + "' must be an unsigned integer");
    }

    uint32_t value = params[key].get<uint32_t>();

    if (value < min_val || value > max_val) {
        throw std::runtime_error("Parameter '" + key + "' out of valid range [" +
                                std::to_string(min_val) + ", " +
                                std::to_string(max_val) + "]");
    }

    return value;
}

/**
 * Get required boolean parameter from JSON object
 */
inline bool GetRequiredBool(const json& params, const std::string& key) {
    if (!params.contains(key)) {
        throw std::runtime_error("Missing required parameter: " + key);
    }

    if (!params[key].is_boolean()) {
        throw std::runtime_error("Parameter '" + key + "' must be a boolean");
    }

    return params[key].get<bool>();
}

/**
 * Get optional boolean parameter with default value
 */
inline bool GetOptionalBool(const json& params, const std::string& key, bool default_value = false) {
    if (!params.contains(key)) {
        return default_value;
    }

    if (!params[key].is_boolean()) {
        throw std::runtime_error("Parameter '" + key + "' must be a boolean");
    }

    return params[key].get<bool>();
}

/**
 * Read an amount in coins from a JSON value and return it in ions.
 * Throws std::runtime_error("Invalid amount for '<field>': <reason>").
 *
 * The checks run in this order and no step multiplies before its range check:
 *  1. string: ParseAmountText.
 *  2. integer: refuse if negative or above 21,000,000, then n times COIN.
 *  3. float: refuse unless finite and 0 <= d <= 21,000,000, then
 *     n = llround(d times 1e8), accepted only if n / 1e8 == d (an exact amount).
 *  4. bool, null, object, array: refused.
 */
inline CAmount AmountFromJson(const json& v, const char* field) {
    const std::string name = field ? field : "";
    const std::string head = "Invalid amount for '" + name + "': ";
    constexpr int64_t kMaxCoins = 21000000;

    if (v.is_string()) {
        CAmount out = 0;
        std::string why;
        if (!ParseAmountText(v.get<std::string>(), out, &why)) {
            throw std::runtime_error(head + why);
        }
        return out;
    }
    if (v.is_number_integer()) {
        if (v.is_number_unsigned()) {
            const uint64_t u = v.get<uint64_t>();
            if (u > static_cast<uint64_t>(kMaxCoins)) throw std::runtime_error(head + "above the maximum supply");
            return static_cast<CAmount>(u) * COIN; // amount-guard: not-an-amount: the exact parser itself; the value was range-checked above
        }
        const int64_t n = v.get<int64_t>();
        if (n < 0) throw std::runtime_error(head + "negative");
        if (n > kMaxCoins) throw std::runtime_error(head + "above the maximum supply");
        return static_cast<CAmount>(n) * COIN; // amount-guard: not-an-amount: the exact parser itself; the value was range-checked above
    }
    if (v.is_number_float()) {
        const double d = v.get<double>(); // amount-guard: not-an-amount: the exact parser itself; checked finite, in range and exact below
        if (!std::isfinite(d)) throw std::runtime_error(head + "not a finite number");
        if (!(d >= 0.0 && d <= static_cast<double>(kMaxCoins))) {
            throw std::runtime_error(head + (d < 0.0 ? "negative" : "above the maximum supply"));
        }
        const long long n = std::llround(d * 1e8); // amount-guard: not-an-amount: the exact parser itself; accepted only if n / 1e8 == d
        if (static_cast<double>(n) / 1e8 != d) {
            throw std::runtime_error(head + "not an exact amount (more than 8 decimals)");
        }
        return static_cast<CAmount>(n);
    }
    throw std::runtime_error(head + "not a number or a string");
}

/**
 * Read a whole-ion amount (x402) from a JSON value.
 * Throws std::runtime_error("Invalid amount for '<field>': <reason>").
 *
 *  1. integer: refuse if negative or above MAX_MONEY; no multiply.
 *  2. string: 1 to 16 characters (the length check is the overflow guard:
 *     MAX_MONEY has 16 digits), ASCII digits only, no leading zero except the
 *     text "0", accumulated by hand in uint64_t (no library conversion), then
 *     refused if above MAX_MONEY.
 *  3. float: refuse unless finite, integral and 0 <= d <= MAX_MONEY (below
 *     2^53, so exact). -0.0 reads as 0.
 *  4. anything else: refused.
 * A zero amount passes; every caller refuses it as before.
 */
inline CAmount IonsFromJson(const json& v, const char* field) {
    const std::string name = field ? field : "";
    const std::string head = "Invalid amount for '" + name + "': ";

    if (v.is_number_integer()) {
        if (v.is_number_unsigned()) {
            const uint64_t u = v.get<uint64_t>();
            if (u > static_cast<uint64_t>(MAX_MONEY)) throw std::runtime_error(head + "above the maximum supply");
            return static_cast<CAmount>(u);
        }
        const int64_t n = v.get<int64_t>();
        if (n < 0) throw std::runtime_error(head + "negative");
        if (n > MAX_MONEY) throw std::runtime_error(head + "above the maximum supply");
        return static_cast<CAmount>(n);
    }
    if (v.is_string()) {
        const std::string& s = v.get_ref<const std::string&>();
        if (s.empty() || s.size() > 16) throw std::runtime_error(head + "too many digits or empty");
        if (s.size() > 1 && s[0] == '0') throw std::runtime_error(head + "leading zero");
        uint64_t acc = 0;
        for (const char c : s) {
            if (c < '0' || c > '9') throw std::runtime_error(head + "not a whole number of ions");
            acc = acc * 10 + static_cast<uint64_t>(c - '0');
        }
        if (acc > static_cast<uint64_t>(MAX_MONEY)) throw std::runtime_error(head + "above the maximum supply");
        return static_cast<CAmount>(acc);
    }
    if (v.is_number_float()) {
        const double d = v.get<double>(); // amount-guard: not-an-amount: the exact parser itself; checked finite, in range and exact below
        if (!std::isfinite(d)) throw std::runtime_error(head + "not a finite number");
        if (!(d >= 0.0 && d <= static_cast<double>(MAX_MONEY))) {
            throw std::runtime_error(head + (d < 0.0 ? "negative" : "above the maximum supply"));
        }
        if (d != std::trunc(d)) throw std::runtime_error(head + "not a whole number of ions");
        return static_cast<CAmount>(d);
    }
    throw std::runtime_error(head + "not a number or a string");
}

/**
 * Count the members named `key` of the one object found by following `path`
 * from the root of the JSON text. A path element is an object member name, or
 * the decimal index of an array element ("0"): the root object is {}, the
 * first entry of "accepts" is {"accepts","0"}. Members of other objects, at
 * any depth, are not counted. Returns false if `text` is not valid JSON.
 */
inline bool CountMembersAtPath(const std::string& text, const std::vector<std::string>& path,
                               const std::string& key, size_t& count) {
    struct Sax : nlohmann::json_sax<json> {
        struct Frame { bool arr; size_t idx; std::string key; };
        const std::vector<std::string>& target;
        const std::string& wanted;
        size_t& n;
        std::vector<Frame> frames;
        std::vector<std::string> cur;
        Sax(const std::vector<std::string>& t, const std::string& w, size_t& c)
            : target(t), wanted(w), n(c) {}
        void Value() { if (!frames.empty() && frames.back().arr) frames.back().idx++; }
        void Open(bool arr) {
            if (!frames.empty()) {
                Frame& p = frames.back();
                cur.push_back(p.arr ? std::to_string(p.idx++) : p.key);
            }
            frames.push_back(Frame{arr, 0, std::string()});
        }
        void Close() {
            frames.pop_back();
            if (!frames.empty()) cur.pop_back();
        }
        bool null() override { Value(); return true; }
        bool boolean(bool) override { Value(); return true; }
        bool number_integer(number_integer_t) override { Value(); return true; }
        bool number_unsigned(number_unsigned_t) override { Value(); return true; }
        bool number_float(number_float_t, const string_t&) override { Value(); return true; }
        bool string(string_t&) override { Value(); return true; }
        bool binary(binary_t&) override { Value(); return true; }
        bool start_object(std::size_t) override { Open(false); return true; }
        bool end_object() override { Close(); return true; }
        bool start_array(std::size_t) override { Open(true); return true; }
        bool end_array() override { Close(); return true; }
        bool key(string_t& k) override {
            frames.back().key = k;
            if (cur == target && k == wanted) n++;
            return true;
        }
        bool parse_error(std::size_t, const std::string&, const nlohmann::detail::exception&) override { return false; }
    };
    count = 0;
    Sax sax(path, key, count);
    return json::sax_parse(text, &sax);
}

} // namespace RPCUtil

#endif // DILITHION_RPC_JSON_UTIL_H
