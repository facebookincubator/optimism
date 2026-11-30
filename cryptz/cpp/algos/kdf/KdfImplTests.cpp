// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/algos/kdf/KdfImpl.h"

#include <array>
#include <cstdint>
#include <vector>

#include <gtest/gtest.h>

namespace cryptz::algos::kdf {
namespace {

using aead::AeadAlgo;
using mac::MacAlgo;

// ---------- HKDF-SHA256 Tests ----------

// Test 1: makeHkdfSha256 with AeadAlgo::AES_256_GCM succeeds
TEST(KdfImplTest, MakeHkdfSha256WithAeadAlgoSucceeds) {
  std::array<std::uint8_t, 32> key = {};
  auto kdf = makeHkdfSha256(key, AeadAlgo::AES_256_GCM);
  ASSERT_NE(kdf, nullptr);
}

// Test 2: makeHkdfSha256 with MacAlgo::HMAC_SHA256 succeeds
TEST(KdfImplTest, MakeHkdfSha256WithMacAlgoSucceeds) {
  std::array<std::uint8_t, 32> key = {};
  auto kdf = makeHkdfSha256(key, MacAlgo::HMAC_SHA256);
  ASSERT_NE(kdf, nullptr);
}

// Test 3: makeHkdfSha256 with wrong key size returns nullptr
TEST(KdfImplTest, MakeHkdfSha256WrongKeySizeReturnsNullptr) {
  std::vector<std::uint8_t> key16(16, 0x42);
  EXPECT_EQ(makeHkdfSha256(key16, AeadAlgo::AES_256_GCM), nullptr);

  std::vector<std::uint8_t> key31(31, 0x42);
  EXPECT_EQ(makeHkdfSha256(key31, AeadAlgo::AES_256_GCM), nullptr);

  std::vector<std::uint8_t> key33(33, 0x42);
  EXPECT_EQ(makeHkdfSha256(key33, AeadAlgo::AES_256_GCM), nullptr);
}

// Test 4: deriveAead succeeds when dstAlgo is AeadAlgo
TEST(KdfImplTest, DeriveAeadSucceedsWithAeadAlgo) {
  std::array<std::uint8_t, 32> key = {};
  auto kdf = makeHkdfSha256(key, AeadAlgo::AES_256_GCM);
  ASSERT_NE(kdf, nullptr);

  std::array<std::uint8_t, 4> info = {'t', 'e', 's', 't'};
  auto aead = kdf->deriveAead(info);
  ASSERT_NE(aead, nullptr);
}

// Test 5: deriveAead returns nullptr when dstAlgo is MacAlgo
TEST(KdfImplTest, DeriveAeadReturnsNullptrWithMacAlgo) {
  std::array<std::uint8_t, 32> key = {};
  auto kdf = makeHkdfSha256(key, MacAlgo::HMAC_SHA256);
  ASSERT_NE(kdf, nullptr);

  std::array<std::uint8_t, 4> info = {'t', 'e', 's', 't'};
  auto aead = kdf->deriveAead(info);
  EXPECT_EQ(aead, nullptr);
}

// Test 6: deriveMac succeeds when dstAlgo is MacAlgo
TEST(KdfImplTest, DeriveMacSucceedsWithMacAlgo) {
  std::array<std::uint8_t, 32> key = {};
  auto kdf = makeHkdfSha256(key, MacAlgo::HMAC_SHA256);
  ASSERT_NE(kdf, nullptr);

  std::array<std::uint8_t, 4> info = {'t', 'e', 's', 't'};
  auto mac = kdf->deriveMac(info);
  ASSERT_NE(mac, nullptr);
}

// Test 7: deriveMac returns nullptr when dstAlgo is AeadAlgo
TEST(KdfImplTest, DeriveMacReturnsNullptrWithAeadAlgo) {
  std::array<std::uint8_t, 32> key = {};
  auto kdf = makeHkdfSha256(key, AeadAlgo::AES_256_GCM);
  ASSERT_NE(kdf, nullptr);

  std::array<std::uint8_t, 4> info = {'t', 'e', 's', 't'};
  auto mac = kdf->deriveMac(info);
  EXPECT_EQ(mac, nullptr);
}

// Test 8: deriveKdf succeeds for both AeadAlgo and MacAlgo
TEST(KdfImplTest, DeriveKdfSucceedsForBothAlgoTypes) {
  std::array<std::uint8_t, 32> key = {};

  auto kdfAead = makeHkdfSha256(key, AeadAlgo::AES_256_GCM);
  ASSERT_NE(kdfAead, nullptr);
  std::array<std::uint8_t, 4> info = {'t', 'e', 's', 't'};
  auto childAead = kdfAead->deriveKdf(info);
  ASSERT_NE(childAead, nullptr);

  auto kdfMac = makeHkdfSha256(key, MacAlgo::HMAC_SHA256);
  ASSERT_NE(kdfMac, nullptr);
  auto childMac = kdfMac->deriveKdf(info);
  ASSERT_NE(childMac, nullptr);
}

// Test 9: Derived Aead is functional (encrypt/decrypt round-trip)
TEST(KdfImplTest, DerivedAeadIsFunctional) {
  std::array<std::uint8_t, 32> key = {};
  auto kdf = makeHkdfSha256(key, AeadAlgo::AES_256_GCM);
  ASSERT_NE(kdf, nullptr);

  std::array<std::uint8_t, 4> info = {'t', 'e', 's', 't'};
  auto aead = kdf->deriveAead(info);
  ASSERT_NE(aead, nullptr);

  std::array<std::uint8_t, 12> nonce = {};
  std::array<std::uint8_t, 0> aad = {};
  std::array<std::uint8_t, 11> plaintext = {
      'h', 'e', 'l', 'l', 'o', ' ', 'w', 'o', 'r', 'l', 'd'};

  std::vector<std::uint8_t> ciphertext(plaintext.size());
  std::vector<std::uint8_t> tag(aead->tagSize());

  ASSERT_TRUE(aead->encrypt(nonce, aad, plaintext, ciphertext, tag));

  std::vector<std::uint8_t> decrypted(ciphertext.size());
  ASSERT_TRUE(aead->decrypt(nonce, aad, ciphertext, tag, decrypted));

  EXPECT_EQ(
      std::vector<std::uint8_t>(plaintext.begin(), plaintext.end()), decrypted);
}

// Test 10: Derived Mac is functional
TEST(KdfImplTest, DerivedMacIsFunctional) {
  std::array<std::uint8_t, 32> key = {};
  auto kdf = makeHkdfSha256(key, MacAlgo::HMAC_SHA256);
  ASSERT_NE(kdf, nullptr);

  std::array<std::uint8_t, 4> info = {'t', 'e', 's', 't'};
  auto mac = kdf->deriveMac(info);
  ASSERT_NE(mac, nullptr);

  std::array<std::uint8_t, 11> message = {
      'h', 'e', 'l', 'l', 'o', ' ', 'w', 'o', 'r', 'l', 'd'};
  std::vector<std::uint8_t> tag(mac->tagSize());

  ASSERT_TRUE(mac->mac(message, tag));
  EXPECT_TRUE(mac->isValidMac(message, tag));
}

// Test 11: Different info produces different derived Aeads
TEST(KdfImplTest, DifferentInfoProducesDifferentAeads) {
  std::array<std::uint8_t, 32> key = {};
  auto kdf = makeHkdfSha256(key, AeadAlgo::AES_256_GCM);
  ASSERT_NE(kdf, nullptr);

  std::array<std::uint8_t, 1> infoA = {'a'};
  std::array<std::uint8_t, 1> infoB = {'b'};

  auto aeadA = kdf->deriveAead(infoA);
  auto aeadB = kdf->deriveAead(infoB);
  ASSERT_NE(aeadA, nullptr);
  ASSERT_NE(aeadB, nullptr);

  std::array<std::uint8_t, 12> nonce = {};
  std::array<std::uint8_t, 0> aad = {};
  std::array<std::uint8_t, 11> plaintext = {
      'h', 'e', 'l', 'l', 'o', ' ', 'w', 'o', 'r', 'l', 'd'};

  std::vector<std::uint8_t> ctA(plaintext.size());
  std::vector<std::uint8_t> tagA(aeadA->tagSize());
  ASSERT_TRUE(aeadA->encrypt(nonce, aad, plaintext, ctA, tagA));

  std::vector<std::uint8_t> ctB(plaintext.size());
  std::vector<std::uint8_t> tagB(aeadB->tagSize());
  ASSERT_TRUE(aeadB->encrypt(nonce, aad, plaintext, ctB, tagB));

  EXPECT_NE(ctA, ctB);
}

// Test 12: Different info produces different derived Macs
TEST(KdfImplTest, DifferentInfoProducesDifferentMacs) {
  std::array<std::uint8_t, 32> key = {};
  auto kdf = makeHkdfSha256(key, MacAlgo::HMAC_SHA256);
  ASSERT_NE(kdf, nullptr);

  std::array<std::uint8_t, 1> infoA = {'a'};
  std::array<std::uint8_t, 1> infoB = {'b'};

  auto macA = kdf->deriveMac(infoA);
  auto macB = kdf->deriveMac(infoB);
  ASSERT_NE(macA, nullptr);
  ASSERT_NE(macB, nullptr);

  std::array<std::uint8_t, 11> message = {
      'h', 'e', 'l', 'l', 'o', ' ', 'w', 'o', 'r', 'l', 'd'};

  std::vector<std::uint8_t> tagA(macA->tagSize());
  std::vector<std::uint8_t> tagB(macB->tagSize());

  ASSERT_TRUE(macA->mac(message, tagA));
  ASSERT_TRUE(macB->mac(message, tagB));

  EXPECT_NE(tagA, tagB);
}

// Test 13: Deterministic derivation
TEST(KdfImplTest, DeterministicDerivation) {
  std::array<std::uint8_t, 32> key = {};
  auto kdf = makeHkdfSha256(key, AeadAlgo::AES_256_GCM);
  ASSERT_NE(kdf, nullptr);

  std::array<std::uint8_t, 4> info = {'t', 'e', 's', 't'};

  auto aead1 = kdf->deriveAead(info);
  auto aead2 = kdf->deriveAead(info);
  ASSERT_NE(aead1, nullptr);
  ASSERT_NE(aead2, nullptr);

  std::array<std::uint8_t, 12> nonce = {};
  std::array<std::uint8_t, 0> aad = {};
  std::array<std::uint8_t, 11> plaintext = {
      'h', 'e', 'l', 'l', 'o', ' ', 'w', 'o', 'r', 'l', 'd'};

  std::vector<std::uint8_t> ct1(plaintext.size());
  std::vector<std::uint8_t> tag1(aead1->tagSize());
  ASSERT_TRUE(aead1->encrypt(nonce, aad, plaintext, ct1, tag1));

  std::vector<std::uint8_t> ct2(plaintext.size());
  std::vector<std::uint8_t> tag2(aead2->tagSize());
  ASSERT_TRUE(aead2->encrypt(nonce, aad, plaintext, ct2, tag2));

  EXPECT_EQ(ct1, ct2);
  EXPECT_EQ(tag1, tag2);
}

// Test 14: Kdf chaining via deriveKdf
TEST(KdfImplTest, KdfChainingViaDeriveKdf) {
  std::array<std::uint8_t, 32> key = {};
  auto kdf = makeHkdfSha256(key, AeadAlgo::AES_256_GCM);
  ASSERT_NE(kdf, nullptr);

  std::array<std::uint8_t, 5> info1 = {'c', 'h', 'a', 'i', 'n'};
  auto childKdf = kdf->deriveKdf(info1);
  ASSERT_NE(childKdf, nullptr);

  // Derive an Aead from the child and verify it's functional
  std::array<std::uint8_t, 4> info2 = {'t', 'e', 's', 't'};
  auto aead = childKdf->deriveAead(info2);
  ASSERT_NE(aead, nullptr);

  std::array<std::uint8_t, 12> nonce = {};
  std::array<std::uint8_t, 0> aad = {};
  std::array<std::uint8_t, 11> plaintext = {
      'h', 'e', 'l', 'l', 'o', ' ', 'w', 'o', 'r', 'l', 'd'};

  std::vector<std::uint8_t> ciphertext(plaintext.size());
  std::vector<std::uint8_t> tag(aead->tagSize());
  ASSERT_TRUE(aead->encrypt(nonce, aad, plaintext, ciphertext, tag));

  std::vector<std::uint8_t> decrypted(ciphertext.size());
  ASSERT_TRUE(aead->decrypt(nonce, aad, ciphertext, tag, decrypted));

  EXPECT_EQ(
      std::vector<std::uint8_t>(plaintext.begin(), plaintext.end()), decrypted);
}

} // namespace
} // namespace cryptz::algos::kdf
