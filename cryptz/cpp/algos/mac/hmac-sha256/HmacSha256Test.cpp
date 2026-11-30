// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/algos/mac/hmac-sha256/HmacSha256.h"

#include <array>
#include <cstdint>
#include <vector>

#include <gtest/gtest.h>

namespace cryptz::algos::mac::hmac_sha256 {
namespace {

// Helper to convert hex string to bytes
std::vector<std::uint8_t> hexToBytes(const std::string& hex) {
  std::vector<std::uint8_t> bytes;
  bytes.reserve(hex.length() / 2);
  for (std::size_t i = 0; i < hex.length(); i += 2) {
    auto byte =
        static_cast<std::uint8_t>(std::stoi(hex.substr(i, 2), nullptr, 16));
    bytes.push_back(byte);
  }
  return bytes;
}

// Test that make returns a valid result with a valid 32-byte key
TEST(HmacSha256Test, MakeReturnsValidResult) {
  std::array<std::uint8_t, 32> key = {};
  auto mac = make(key);
  ASSERT_NE(mac, nullptr);
  EXPECT_EQ(mac->tagSize(), 32u);
}

// Test bad inputs to make return nullptr
TEST(HmacSha256Test, MakeBadInputsReturnNullptr) {
  // Empty key
  std::vector<std::uint8_t> emptyKey;
  EXPECT_EQ(make(emptyKey), nullptr);

  // Too short key (31 bytes)
  std::vector<std::uint8_t> shortKey(31, 0x42);
  EXPECT_EQ(make(shortKey), nullptr);

  // Too long key (33 bytes)
  std::vector<std::uint8_t> longKey(33, 0x42);
  EXPECT_EQ(make(longKey), nullptr);

  // 16-byte key
  std::vector<std::uint8_t> key16(16, 0x42);
  EXPECT_EQ(make(key16), nullptr);
}

// Test vector from RFC 4231 Test Case 2
TEST(HmacSha256Test, Rfc4231TestCase2) {
  auto key = hexToBytes("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
  auto message = hexToBytes("4869205468657265");
  auto expectedTag = hexToBytes(
      "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");

  // The key from the test vector is 20 bytes, but haberdashery requires 32
  // bytes. Pad with zeros.
  std::vector<std::uint8_t> paddedKey(32, 0);
  std::copy(key.begin(), key.end(), paddedKey.begin());

  auto mac = make(paddedKey);
  ASSERT_NE(mac, nullptr);

  std::vector<std::uint8_t> tag(32);
  ASSERT_TRUE(mac->mac(message, tag));
  EXPECT_EQ(tag, expectedTag);

  // Verify using isValidMac
  EXPECT_TRUE(mac->isValidMac(message, expectedTag));
}

} // namespace
} // namespace cryptz::algos::mac::hmac_sha256
