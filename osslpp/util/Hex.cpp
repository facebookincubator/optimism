// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "meta_crypto/util/Hex.h"

#include <string>

// Encode/decode hex without external dependencies.

namespace meta_crypto::hex {
namespace {
int nibble(char c) {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return c - 'a' + 10;
  }
  if (c >= 'A' && c <= 'F') {
    return c - 'A' + 10;
  }
  return -1;
}
} // namespace

std::vector<uint8_t> toBytes(std::string_view s) {
  // Odd-length input returns an empty vector. On an invalid digit, decoding
  // stops and any remaining output bytes are left zeroed.
  if (s.size() % 2 != 0) {
    return {};
  }
  std::vector<uint8_t> result(s.size() / 2);
  for (size_t i = 0; i < result.size(); ++i) {
    int high = nibble(s[2 * i]);
    int low = nibble(s[2 * i + 1]);
    if (high < 0 || low < 0) {
      break;
    }
    result[i] = static_cast<uint8_t>((high << 4) | low);
  }
  return result;
}

std::string fromBytes(std::span<const uint8_t> d) {
  static constexpr char kDigits[] = "0123456789abcdef";
  std::string result;
  result.reserve(2 * d.size());
  for (uint8_t b : d) {
    result.push_back(kDigits[b >> 4]);
    result.push_back(kDigits[b & 0xf]);
  }
  return result;
}
} // namespace meta_crypto::hex
