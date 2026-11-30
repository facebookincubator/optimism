// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/algos/aead/aes256gcm/Aes256Gcm.h"

#include <array>
#include <cstdint>
#include <vector>

#include <gtest/gtest.h>

namespace cryptz::algos::aead::aes256gcm {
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
TEST(Aes256GcmTest, MakeReturnsValidResult) {
  std::array<std::uint8_t, 32> key = {};
  auto aead = make(key);
  ASSERT_NE(aead, nullptr);
  EXPECT_EQ(aead->nonceSize(), 12u);
  EXPECT_EQ(aead->tagSize(), 16u);
}

// Test bad inputs to make return nullptr
TEST(Aes256GcmTest, MakeBadInputsReturnNullptr) {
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

// Test Vector 1 (NIST SP 800-38D, Test Case 16)
TEST(Aes256GcmTest, TestVector1) {
  auto key = hexToBytes(
      "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
  auto nonce = hexToBytes("cafebabefacedbaddecaf888");
  auto aad = hexToBytes("feedfacedeadbeeffeedfacedeadbeefabaddad2");
  auto plaintext = hexToBytes(
      "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c9595"
      "6809532fcf0e2449a6b525b16aedf5aa0de657ba637b39");
  auto expectedCiphertext = hexToBytes(
      "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e4859"
      "0dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662");
  auto expectedTag = hexToBytes("76fc6ece0f4e1768cddf8853bb2d551b");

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

// Test Vector 2 (zero key, zero nonce, 16-byte zero plaintext)
TEST(Aes256GcmTest, TestVector2) {
  auto key = hexToBytes(
      "0000000000000000000000000000000000000000000000000000000000000000");
  auto nonce = hexToBytes("000000000000000000000000");
  auto plaintext = hexToBytes("00000000000000000000000000000000");
  auto expectedCiphertext = hexToBytes("cea7403d4d606b6e074ec5d3baf39d18");
  auto expectedTag = hexToBytes("d0d1c8a799996bf0265b98b5d48ab919");

  auto aead = make(key);
  ASSERT_NE(aead, nullptr);

  std::vector<std::uint8_t> ciphertext(plaintext.size());
  std::vector<std::uint8_t> tag(16);
  ASSERT_TRUE(aead->encrypt(nonce, {}, plaintext, ciphertext, tag));
  EXPECT_EQ(ciphertext, expectedCiphertext);
  EXPECT_EQ(tag, expectedTag);

  std::vector<std::uint8_t> decrypted(ciphertext.size());
  ASSERT_TRUE(aead->decrypt(nonce, {}, ciphertext, tag, decrypted));
  EXPECT_EQ(decrypted, plaintext);
}

// Test Vector 3 (zero key, zero nonce, empty plaintext)
TEST(Aes256GcmTest, TestVector3) {
  auto key = hexToBytes(
      "0000000000000000000000000000000000000000000000000000000000000000");
  auto nonce = hexToBytes("000000000000000000000000");
  auto expectedTag = hexToBytes("530f8afbc74536b9a963b4f1c4cb738b");

  auto aead = make(key);
  ASSERT_NE(aead, nullptr);

  std::vector<std::uint8_t> plaintext;
  std::vector<std::uint8_t> ciphertext;
  std::vector<std::uint8_t> tag(16);
  ASSERT_TRUE(aead->encrypt(nonce, {}, plaintext, ciphertext, tag));
  EXPECT_TRUE(ciphertext.empty());
  EXPECT_EQ(tag, expectedTag);

  std::vector<std::uint8_t> decrypted;
  ASSERT_TRUE(aead->decrypt(nonce, {}, ciphertext, tag, decrypted));
  EXPECT_TRUE(decrypted.empty());
}

} // namespace
} // namespace cryptz::algos::aead::aes256gcm
