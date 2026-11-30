// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/algos/aead/aes256gcmdndk/Aes256GcmDndk.h"

#include <array>
#include <cstdint>
#include <vector>

#include <gtest/gtest.h>

namespace cryptz::algos::aead::aes256gcmdndk {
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
TEST(Aes256GcmDndkTest, MakeReturnsValidResult) {
  std::array<std::uint8_t, 32> key = {};
  auto aead = make(key);
  ASSERT_NE(aead, nullptr);
  EXPECT_EQ(aead->nonceSize(), 24u);
  EXPECT_EQ(aead->tagSize(), 16u);
}

// Test bad inputs to make return nullptr
TEST(Aes256GcmDndkTest, MakeBadInputsReturnNullptr) {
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

// Test Vector
TEST(Aes256GcmDndkTest, TestVector1) {
  auto key = hexToBytes(
      "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
  auto nonce = hexToBytes("0102030405060708090a0b0c0d0e0f101112131415161718");
  auto aad = hexToBytes("0011223344");
  auto plaintext = hexToBytes("cafebabe");
  auto expectedCiphertext = hexToBytes("2d2f0fbf");
  auto expectedTag = hexToBytes("0a1f72c6ab6b98fa236688410c10dd7b");

  auto aead = make(key);
  ASSERT_NE(aead, nullptr);

  // Test encryption
  std::vector<std::uint8_t> ciphertext(plaintext.size());
  std::vector<std::uint8_t> tag(16);
  ASSERT_TRUE(aead->encrypt(nonce, aad, plaintext, ciphertext, tag));
  EXPECT_EQ(ciphertext, expectedCiphertext);
  EXPECT_EQ(tag, expectedTag);

  // Test decryption
  std::vector<std::uint8_t> decrypted(ciphertext.size());
  ASSERT_TRUE(aead->decrypt(nonce, aad, ciphertext, tag, decrypted));
  EXPECT_EQ(decrypted, plaintext);
}

} // namespace
} // namespace cryptz::algos::aead::aes256gcmdndk
