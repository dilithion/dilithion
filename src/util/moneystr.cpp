// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

#include <util/moneystr.h>

#include <cstdint>

namespace {
bool Refuse(std::string* error, const char* reason)
{
    if (error) *error = reason;
    return false;
}
} // namespace

// Grammar: ^(0|[1-9][0-9]{0,7})(\.[0-9]{1,8})?$ and a value of at most
// MAX_MONEY. The integer part has at most 8 digits, so the value is at most
// 99,999,999.99999999 coins and fits an int64 before the MAX_MONEY check:
// nothing here can overflow.
bool ParseAmountText(std::string_view text, CAmount& out, std::string* error)
{
    if (text.empty()) return Refuse(error, "empty text");

    size_t i = 0;
    int64_t whole = 0;
    if (text[0] == '0') {
        i = 1;
    } else if (text[0] >= '1' && text[0] <= '9') {
        size_t digits = 0;
        while (i < text.size() && text[i] >= '0' && text[i] <= '9') {
            if (++digits > 8) return Refuse(error, "more than 8 integer digits");
            whole = whole * 10 + (text[i] - '0');
            ++i;
        }
    } else {
        return Refuse(error, "not a plain decimal number");
    }

    int64_t frac = 0;
    if (i < text.size()) {
        if (text[i] != '.') return Refuse(error, "not a plain decimal number");
        ++i;
        size_t digits = 0;
        while (i < text.size() && text[i] >= '0' && text[i] <= '9') {
            if (++digits > 8) return Refuse(error, "more than 8 decimals");
            frac = frac * 10 + (text[i] - '0');
            ++i;
        }
        if (digits == 0) return Refuse(error, "no digits after the decimal point");
        if (i != text.size()) return Refuse(error, "not a plain decimal number");
        for (size_t k = digits; k < 8; ++k) frac *= 10;
    }

    const int64_t value = whole * COIN + frac;
    if (value > MAX_MONEY) return Refuse(error, "above the maximum supply");
    out = value;
    return true;
}
