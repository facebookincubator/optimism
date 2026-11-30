// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/algos/aead/aes128gcm/Aes128Gcm.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <random>
#include <vector>

#include <gtest/gtest.h>

namespace cryptz::algos::aead::aes128gcm {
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

// Helper to generate random bytes
std::vector<std::uint8_t> randomBytes(std::size_t size) {
  std::vector<std::uint8_t> bytes(size);
  std::random_device rd;
  std::mt19937 gen(rd());
  std::uniform_int_distribution<int> dist(0, 255);
  for (auto& byte : bytes) {
    byte = static_cast<std::uint8_t>(dist(gen));
  }
  return bytes;
}

// Test 1: Basic encrypt/decrypt round-trip
TEST(Aes128GcmTest, BasicRoundTrip) {
  auto key = randomBytes(16);
  auto aead = make(key);
  ASSERT_NE(aead, nullptr);

  std::array<std::uint8_t, 12> nonce = {};
  std::vector<std::uint8_t> plaintext = {
      'H', 'e', 'l', 'l', 'o', ',', ' ', 'W', 'o', 'r', 'l', 'd', '!'};
  std::vector<std::uint8_t> ciphertext(plaintext.size());
  std::array<std::uint8_t, 16> tag = {};

  ASSERT_TRUE(aead->encrypt(nonce, {}, plaintext, ciphertext, tag));

  std::vector<std::uint8_t> decrypted(ciphertext.size());
  ASSERT_TRUE(aead->decrypt(nonce, {}, ciphertext, tag, decrypted));

  EXPECT_EQ(decrypted, plaintext);
}

// Test 2: nonceSize() and tagSize() accessors
TEST(Aes128GcmTest, SizeAccessors) {
  auto key = randomBytes(16);
  auto aead = make(key);
  ASSERT_NE(aead, nullptr);

  EXPECT_EQ(aead->nonceSize(), 12u);
  EXPECT_EQ(aead->tagSize(), 16u);
}

// Test 3: Corruption detection -- bad key
TEST(Aes128GcmTest, CorruptionDetectionBadKey) {
  auto key = randomBytes(16);
  auto aead = make(key);
  ASSERT_NE(aead, nullptr);

  std::array<std::uint8_t, 12> nonce = {};
  std::vector<std::uint8_t> plaintext = {'t', 'e', 's', 't'};
  std::vector<std::uint8_t> ciphertext(plaintext.size());
  std::array<std::uint8_t, 16> tag = {};

  ASSERT_TRUE(aead->encrypt(nonce, {}, plaintext, ciphertext, tag));

  // Try decrypting with each bit-flipped key
  for (std::size_t i = 0; i < 16; ++i) {
    auto badKey = key;
    badKey[i] ^= 0x01; // Flip one bit
    auto badAead = make(badKey);
    ASSERT_NE(badAead, nullptr);

    std::vector<std::uint8_t> decrypted(ciphertext.size());
    EXPECT_FALSE(badAead->decrypt(nonce, {}, ciphertext, tag, decrypted))
        << "Decryption should fail with corrupted key at byte " << i;
  }
}

// Test 4: Corruption detection -- bad nonce
TEST(Aes128GcmTest, CorruptionDetectionBadNonce) {
  auto key = randomBytes(16);
  auto aead = make(key);
  ASSERT_NE(aead, nullptr);

  std::array<std::uint8_t, 12> nonce = {};
  std::vector<std::uint8_t> plaintext = {'t', 'e', 's', 't'};
  std::vector<std::uint8_t> ciphertext(plaintext.size());
  std::array<std::uint8_t, 16> tag = {};

  ASSERT_TRUE(aead->encrypt(nonce, {}, plaintext, ciphertext, tag));

  // Try decrypting with each bit-flipped nonce
  for (std::size_t i = 0; i < 12; ++i) {
    auto badNonce = nonce;
    badNonce[i] ^= 0x01; // Flip one bit
    std::vector<std::uint8_t> decrypted(ciphertext.size());
    EXPECT_FALSE(aead->decrypt(badNonce, {}, ciphertext, tag, decrypted))
        << "Decryption should fail with corrupted nonce at byte " << i;
  }
}

// Test 5: Corruption detection -- bad ciphertext
TEST(Aes128GcmTest, CorruptionDetectionBadCiphertext) {
  auto key = randomBytes(16);
  auto aead = make(key);
  ASSERT_NE(aead, nullptr);

  std::array<std::uint8_t, 12> nonce = {};
  std::vector<std::uint8_t> plaintext = {'t', 'e', 's', 't'};
  std::vector<std::uint8_t> ciphertext(plaintext.size());
  std::array<std::uint8_t, 16> tag = {};

  ASSERT_TRUE(aead->encrypt(nonce, {}, plaintext, ciphertext, tag));

  // Try decrypting with each bit-flipped ciphertext
  for (std::size_t i = 0; i < ciphertext.size(); ++i) {
    auto badCiphertext = ciphertext;
    badCiphertext[i] ^= 0x01; // Flip one bit
    std::vector<std::uint8_t> decrypted(badCiphertext.size());
    EXPECT_FALSE(aead->decrypt(nonce, {}, badCiphertext, tag, decrypted))
        << "Decryption should fail with corrupted ciphertext at byte " << i;
  }
}

// Test 6: Corruption detection -- bad tag
TEST(Aes128GcmTest, CorruptionDetectionBadTag) {
  auto key = randomBytes(16);
  auto aead = make(key);
  ASSERT_NE(aead, nullptr);

  std::array<std::uint8_t, 12> nonce = {};
  std::vector<std::uint8_t> plaintext = {'t', 'e', 's', 't'};
  std::vector<std::uint8_t> ciphertext(plaintext.size());
  std::array<std::uint8_t, 16> tag = {};

  ASSERT_TRUE(aead->encrypt(nonce, {}, plaintext, ciphertext, tag));

  // Try decrypting with each bit-flipped tag
  for (std::size_t i = 0; i < 16; ++i) {
    auto badTag = tag;
    badTag[i] ^= 0x01; // Flip one bit
    std::vector<std::uint8_t> decrypted(ciphertext.size());
    EXPECT_FALSE(aead->decrypt(nonce, {}, ciphertext, badTag, decrypted))
        << "Decryption should fail with corrupted tag at byte " << i;
  }
}

// Test 7: NIST test vector (SP 800-38D, Test Case 4)
TEST(Aes128GcmTest, NistTestCase4) {
  auto key = hexToBytes("feffe9928665731c6d6a8f9467308308");
  auto nonce = hexToBytes("cafebabefacedbaddecaf888");
  auto aad = hexToBytes("feedfacedeadbeeffeedfacedeadbeefabaddad2");
  auto plaintext = hexToBytes(
      "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c9595"
      "6809532fcf0e2449a6b525b16aedf5aa0de657ba637b39");
  auto expectedCiphertext = hexToBytes(
      "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b254"
      "66931c7d8f6a5aac84aa051ba30b396a0aac973d58e091");
  auto expectedTag = hexToBytes("5bc94fbc3221a5db94fae95ae7121a47");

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

// Test 8: Empty plaintext with AAD
TEST(Aes128GcmTest, EmptyPlaintextWithAad) {
  auto key = randomBytes(16);
  auto aead = make(key);
  ASSERT_NE(aead, nullptr);

  std::array<std::uint8_t, 12> nonce = {};
  std::vector<std::uint8_t> aad = {'a', 'u', 't', 'h', ' ', 'd', 'a', 't', 'a'};
  std::vector<std::uint8_t> plaintext;
  std::vector<std::uint8_t> ciphertext;
  std::array<std::uint8_t, 16> tag = {};

  ASSERT_TRUE(aead->encrypt(nonce, aad, plaintext, ciphertext, tag));
  EXPECT_TRUE(ciphertext.empty());

  // Decrypt should succeed
  std::vector<std::uint8_t> decrypted;
  ASSERT_TRUE(aead->decrypt(nonce, aad, ciphertext, tag, decrypted));
  EXPECT_TRUE(decrypted.empty());

  // Flipping a bit in AAD should cause decryption to fail
  auto badAad = aad;
  badAad[0] ^= 0x01;
  EXPECT_FALSE(aead->decrypt(nonce, badAad, ciphertext, tag, decrypted));
}

// Test 9: Empty plaintext and empty AAD
TEST(Aes128GcmTest, EmptyPlaintextAndEmptyAad) {
  auto key = randomBytes(16);
  auto aead = make(key);
  ASSERT_NE(aead, nullptr);

  std::array<std::uint8_t, 12> nonce = {};
  std::vector<std::uint8_t> plaintext;
  std::vector<std::uint8_t> ciphertext;
  std::array<std::uint8_t, 16> tag = {};

  ASSERT_TRUE(aead->encrypt(nonce, {}, plaintext, ciphertext, tag));
  EXPECT_TRUE(ciphertext.empty());

  // Tag should be non-zero (authentication still happens)
  bool allZero =
      std::all_of(tag.begin(), tag.end(), [](auto b) { return b == 0; });
  EXPECT_FALSE(allZero);

  // Decrypt should succeed
  std::vector<std::uint8_t> decrypted;
  ASSERT_TRUE(aead->decrypt(nonce, {}, ciphertext, tag, decrypted));
  EXPECT_TRUE(decrypted.empty());
}

// Test 10: Large plaintext
TEST(Aes128GcmTest, LargePlaintext) {
  auto key = randomBytes(16);
  auto aead = make(key);
  ASSERT_NE(aead, nullptr);

  std::array<std::uint8_t, 12> nonce = {};
  auto plaintext = randomBytes(1024 * 1024); // 1 MB
  std::vector<std::uint8_t> ciphertext(plaintext.size());
  std::array<std::uint8_t, 16> tag = {};

  ASSERT_TRUE(aead->encrypt(nonce, {}, plaintext, ciphertext, tag));

  std::vector<std::uint8_t> decrypted(ciphertext.size());
  ASSERT_TRUE(aead->decrypt(nonce, {}, ciphertext, tag, decrypted));
  EXPECT_EQ(decrypted, plaintext);
}

// Test 11: Wrong key size rejected
TEST(Aes128GcmTest, WrongKeySizeRejected) {
  // 32 bytes (too long)
  auto key32 = randomBytes(32);
  EXPECT_EQ(make(key32), nullptr);

  // 15 bytes (too short)
  auto key15 = randomBytes(15);
  EXPECT_EQ(make(key15), nullptr);

  // 17 bytes (too long)
  auto key17 = randomBytes(17);
  EXPECT_EQ(make(key17), nullptr);

  // Empty key
  std::vector<std::uint8_t> emptyKey;
  EXPECT_EQ(make(emptyKey), nullptr);
}

// Test 12: Wrong nonce size rejected
TEST(Aes128GcmTest, WrongNonceSizeRejected) {
  auto key = randomBytes(16);
  auto aead = make(key);
  ASSERT_NE(aead, nullptr);

  std::vector<std::uint8_t> plaintext = {'t', 'e', 's', 't'};
  std::vector<std::uint8_t> ciphertext(plaintext.size());
  std::array<std::uint8_t, 16> tag = {};

  // 11 bytes nonce (too short)
  std::array<std::uint8_t, 11> shortNonce = {};
  EXPECT_FALSE(aead->encrypt(shortNonce, {}, plaintext, ciphertext, tag));

  // 13 bytes nonce (too long)
  std::array<std::uint8_t, 13> longNonce = {};
  EXPECT_FALSE(aead->encrypt(longNonce, {}, plaintext, ciphertext, tag));

  // Empty nonce
  std::vector<std::uint8_t> emptyNonce;
  EXPECT_FALSE(aead->encrypt(emptyNonce, {}, plaintext, ciphertext, tag));
}

// Test 13: Wrong tag size rejected
TEST(Aes128GcmTest, WrongTagSizeRejected) {
  auto key = randomBytes(16);
  auto aead = make(key);
  ASSERT_NE(aead, nullptr);

  std::array<std::uint8_t, 12> nonce = {};
  std::vector<std::uint8_t> plaintext = {'t', 'e', 's', 't'};
  std::vector<std::uint8_t> ciphertext(plaintext.size());

  // Encrypt with wrong tag size
  std::array<std::uint8_t, 15> shortTag = {};
  EXPECT_FALSE(aead->encrypt(nonce, {}, plaintext, ciphertext, shortTag));

  std::array<std::uint8_t, 17> longTag = {};
  EXPECT_FALSE(aead->encrypt(nonce, {}, plaintext, ciphertext, longTag));

  // First encrypt with correct tag
  std::array<std::uint8_t, 16> tag = {};
  ASSERT_TRUE(aead->encrypt(nonce, {}, plaintext, ciphertext, tag));

  // Decrypt with wrong tag size
  std::vector<std::uint8_t> decrypted(ciphertext.size());
  EXPECT_FALSE(aead->decrypt(nonce, {}, ciphertext, shortTag, decrypted));
  EXPECT_FALSE(aead->decrypt(nonce, {}, ciphertext, longTag, decrypted));
}

// Test 14: Plaintext zeroed on authentication failure
TEST(Aes128GcmTest, PlaintextZeroedOnFailure) {
  auto key = randomBytes(16);
  auto aead = make(key);
  ASSERT_NE(aead, nullptr);

  std::array<std::uint8_t, 12> nonce = {};
  std::vector<std::uint8_t> plaintext = {'t', 'e', 's', 't'};
  std::vector<std::uint8_t> ciphertext(plaintext.size());
  std::array<std::uint8_t, 16> tag = {};

  ASSERT_TRUE(aead->encrypt(nonce, {}, plaintext, ciphertext, tag));

  // Corrupt the tag
  auto badTag = tag;
  badTag[0] ^= 0x01;

  // Pre-fill the output buffer
  std::vector<std::uint8_t> decrypted(ciphertext.size(), 0xFF);
  EXPECT_FALSE(aead->decrypt(nonce, {}, ciphertext, badTag, decrypted));

  // Output buffer should be zeroed
  for (auto byte : decrypted) {
    EXPECT_EQ(byte, 0u);
  }
}

// Test 15: Deterministic output
TEST(Aes128GcmTest, DeterministicOutput) {
  auto key = randomBytes(16);
  auto aead = make(key);
  ASSERT_NE(aead, nullptr);

  std::array<std::uint8_t, 12> nonce = {};
  std::vector<std::uint8_t> aad = {'a', 'a', 'd'};
  std::vector<std::uint8_t> plaintext = {'t', 'e', 's', 't'};

  std::vector<std::uint8_t> ciphertext1(plaintext.size());
  std::array<std::uint8_t, 16> tag1 = {};
  ASSERT_TRUE(aead->encrypt(nonce, aad, plaintext, ciphertext1, tag1));

  std::vector<std::uint8_t> ciphertext2(plaintext.size());
  std::array<std::uint8_t, 16> tag2 = {};
  ASSERT_TRUE(aead->encrypt(nonce, aad, plaintext, ciphertext2, tag2));

  EXPECT_EQ(ciphertext1, ciphertext2);
  EXPECT_EQ(tag1, tag2);
}

// Test 16: Different nonces produce different ciphertexts
TEST(Aes128GcmTest, DifferentNoncesDifferentCiphertexts) {
  auto key = randomBytes(16);
  auto aead = make(key);
  ASSERT_NE(aead, nullptr);

  std::array<std::uint8_t, 12> nonce1 = {};
  std::array<std::uint8_t, 12> nonce2 = {};
  nonce2[0] = 0x01;

  std::vector<std::uint8_t> plaintext = {'t', 'e', 's', 't'};

  std::vector<std::uint8_t> ciphertext1(plaintext.size());
  std::array<std::uint8_t, 16> tag1 = {};
  ASSERT_TRUE(aead->encrypt(nonce1, {}, plaintext, ciphertext1, tag1));

  std::vector<std::uint8_t> ciphertext2(plaintext.size());
  std::array<std::uint8_t, 16> tag2 = {};
  ASSERT_TRUE(aead->encrypt(nonce2, {}, plaintext, ciphertext2, tag2));

  EXPECT_NE(ciphertext1, ciphertext2);
}

// Test 17: Different keys produce different ciphertexts
TEST(Aes128GcmTest, DifferentKeysDifferentCiphertexts) {
  auto key1 = randomBytes(16);
  auto key2 = randomBytes(16);
  auto aead1 = make(key1);
  auto aead2 = make(key2);
  ASSERT_NE(aead1, nullptr);
  ASSERT_NE(aead2, nullptr);

  std::array<std::uint8_t, 12> nonce = {};
  std::vector<std::uint8_t> plaintext = {'t', 'e', 's', 't'};

  std::vector<std::uint8_t> ciphertext1(plaintext.size());
  std::array<std::uint8_t, 16> tag1 = {};
  ASSERT_TRUE(aead1->encrypt(nonce, {}, plaintext, ciphertext1, tag1));

  std::vector<std::uint8_t> ciphertext2(plaintext.size());
  std::array<std::uint8_t, 16> tag2 = {};
  ASSERT_TRUE(aead2->encrypt(nonce, {}, plaintext, ciphertext2, tag2));

  EXPECT_NE(ciphertext1, ciphertext2);
}

// Test 18: AAD mismatch causes decryption failure
TEST(Aes128GcmTest, AadMismatchFailure) {
  auto key = randomBytes(16);
  auto aead = make(key);
  ASSERT_NE(aead, nullptr);

  std::array<std::uint8_t, 12> nonce = {};
  std::vector<std::uint8_t> aad1 = {'a', 'a', 'd', '1'};
  std::vector<std::uint8_t> aad2 = {'a', 'a', 'd', '2'};
  std::vector<std::uint8_t> plaintext = {'t', 'e', 's', 't'};
  std::vector<std::uint8_t> ciphertext(plaintext.size());
  std::array<std::uint8_t, 16> tag = {};

  ASSERT_TRUE(aead->encrypt(nonce, aad1, plaintext, ciphertext, tag));

  std::vector<std::uint8_t> decrypted(ciphertext.size());
  EXPECT_FALSE(aead->decrypt(nonce, aad2, ciphertext, tag, decrypted));
}

// Test 19: Additional NIST test vectors (SP 800-38D, Test Cases 1, 2 and 3)
TEST(Aes128GcmTest, NistTestCase1) {
  auto key = hexToBytes("00000000000000000000000000000000");
  auto nonce = hexToBytes("000000000000000000000000");
  auto expectedTag = hexToBytes("58e2fccefa7e3061367f1d57a4e7455a");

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

TEST(Aes128GcmTest, NistTestCase2) {
  auto key = hexToBytes("00000000000000000000000000000000");
  auto nonce = hexToBytes("000000000000000000000000");
  auto plaintext = hexToBytes("00000000000000000000000000000000");
  auto expectedCiphertext = hexToBytes("0388dace60b6a392f328c2b971b2fe78");
  auto expectedTag = hexToBytes("ab6e47d42cec13bdf53a67b21257bddf");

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

TEST(Aes128GcmTest, NistTestCase3) {
  auto key = hexToBytes("feffe9928665731c6d6a8f9467308308");
  auto nonce = hexToBytes("cafebabefacedbaddecaf888");
  auto plaintext = hexToBytes(
      "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c9595"
      "6809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255");
  auto expectedCiphertext = hexToBytes(
      "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b254"
      "66931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985");
  auto expectedTag = hexToBytes("4d5c2af327cd64a62cf35abd2ba6fab4");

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

} // namespace
} // namespace cryptz::algos::aead::aes128gcm
