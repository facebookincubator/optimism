// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/algos/mac/siv-mac/SivMac.h"

#include <array>
#include <cstdint>
#include <vector>

#include <gtest/gtest.h>

namespace cryptz::algos::mac::siv_mac {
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
TEST(SivMacTest, MakeReturnsValidResult) {
  std::array<std::uint8_t, 32> key = {};
  auto mac = make(key);
  ASSERT_NE(mac, nullptr);
  EXPECT_EQ(mac->tagSize(), 16u);
}

// Test bad inputs to make return nullptr
TEST(SivMacTest, MakeBadInputsReturnNullptr) {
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

// Test vector
TEST(SivMacTest, TestVector) {
  auto key = hexToBytes(
      "3c535de192eaed3822a2fbbe2ca9dfc88255e14a661b8aa82cc54236093bbc23");
  auto message = hexToBytes(
      "734320ccc9d9bbbb19cb81b2af4ecbc3e72834321f7aa0f70b7282b4f33df23f167541");
  auto expectedTag = hexToBytes("be30422236fe953a6aff5629570ae44d");

  auto mac = make(key);
  ASSERT_NE(mac, nullptr);

  std::vector<std::uint8_t> tag(16);
  ASSERT_TRUE(mac->mac(message, tag));
  EXPECT_EQ(tag, expectedTag);

  // Verify using isValidMac
  EXPECT_TRUE(mac->isValidMac(message, expectedTag));
}

} // namespace
} // namespace cryptz::algos::mac::siv_mac
