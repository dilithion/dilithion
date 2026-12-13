// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_UTIL_MONEYSTR_H
#define DILITHION_UTIL_MONEYSTR_H

#include <amount.h>

#include <string>
#include <string_view>

/**
 * Parse a decimal amount text ("0.29", "21000000") into ions.
 * Returns false and fills *error (when given) if the text is not an amount.
 */
bool ParseAmountText(std::string_view text, CAmount& out, std::string* error);

#endif // DILITHION_UTIL_MONEYSTR_H
