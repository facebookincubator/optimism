// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/algos/kem/mlkem768/MlKem768Decaps.h"
#include "xsec_crypto/cryptz/cpp/algos/kem/mlkem768/MlKem768Encaps.h"

#include <cstdint>
#include <vector>

#include <gtest/gtest.h>

#include "xsec_crypto/cryptz/cpp/primitives/kem/mlkem768/MlKem768.h"

namespace cryptz::algos::kem::mlkem768 {
namespace {

constexpr std::size_t kPk = 1184;
constexpr std::size_t kSk = 2400;
constexpr std::size_t kCt = 1088;
constexpr std::size_t kSs = 32;

// Test 1: End-to-end round-trip via algo layer
TEST(MlKem768AlgoTest, EndToEndRoundTrip) {
  auto primitive = primitives::kem::mlkem768::make();
  ASSERT_NE(primitive, nullptr);

  std::vector<std::uint8_t> sk(kSk);
  std::vector<std::uint8_t> pk(kPk);
  ASSERT_TRUE(primitive->generateKeyPair(sk, pk));

  auto encaps = makeEncaps(pk);
  ASSERT_NE(encaps, nullptr);

  auto decaps = makeDecaps(sk);
  ASSERT_NE(decaps, nullptr);

  std::vector<std::uint8_t> ct(kCt);
  std::vector<std::uint8_t> ssEncaps(kSs);
  ASSERT_TRUE(encaps->encapsulate(ct, ssEncaps));

  std::vector<std::uint8_t> ssDecaps(kSs);
  ASSERT_TRUE(decaps->decapsulate(ct, ssDecaps));

  EXPECT_EQ(ssEncaps, ssDecaps);
}

// Test 2: Invalid public key size returns nullptr
TEST(MlKem768AlgoTest, InvalidPublicKeySizeReturnsNullptr) {
  std::vector<std::uint8_t> shortKey(kPk - 1, 0x42);
  EXPECT_EQ(makeEncaps(shortKey), nullptr);

  std::vector<std::uint8_t> longKey(kPk + 1, 0x42);
  EXPECT_EQ(makeEncaps(longKey), nullptr);

  std::vector<std::uint8_t> emptyKey;
  EXPECT_EQ(makeEncaps(emptyKey), nullptr);
}

// Test 3: Invalid private key size returns nullptr
TEST(MlKem768AlgoTest, InvalidPrivateKeySizeReturnsNullptr) {
  std::vector<std::uint8_t> shortKey(kSk - 1, 0x42);
  EXPECT_EQ(makeDecaps(shortKey), nullptr);

  std::vector<std::uint8_t> longKey(kSk + 1, 0x42);
  EXPECT_EQ(makeDecaps(longKey), nullptr);

  std::vector<std::uint8_t> emptyKey;
  EXPECT_EQ(makeDecaps(emptyKey), nullptr);
}

// Test 4: Multiple encapsulations produce different results
TEST(MlKem768AlgoTest, MultipleEncapsDifferentResults) {
  auto primitive = primitives::kem::mlkem768::make();
  ASSERT_NE(primitive, nullptr);

  std::vector<std::uint8_t> sk(kSk);
  std::vector<std::uint8_t> pk(kPk);
  ASSERT_TRUE(primitive->generateKeyPair(sk, pk));

  auto encaps = makeEncaps(pk);
  ASSERT_NE(encaps, nullptr);

  std::vector<std::uint8_t> ct1(kCt);
  std::vector<std::uint8_t> ss1(kSs);
  ASSERT_TRUE(encaps->encapsulate(ct1, ss1));

  std::vector<std::uint8_t> ct2(kCt);
  std::vector<std::uint8_t> ss2(kSs);
  ASSERT_TRUE(encaps->encapsulate(ct2, ss2));

  EXPECT_NE(ct1, ct2);
  EXPECT_NE(ss1, ss2);
}

// Test 5: Corrupted ciphertext produces different shared secret
TEST(MlKem768AlgoTest, CorruptedCiphertextHandling) {
  auto primitive = primitives::kem::mlkem768::make();
  ASSERT_NE(primitive, nullptr);

  std::vector<std::uint8_t> sk(kSk);
  std::vector<std::uint8_t> pk(kPk);
  ASSERT_TRUE(primitive->generateKeyPair(sk, pk));

  auto encaps = makeEncaps(pk);
  ASSERT_NE(encaps, nullptr);

  auto decaps = makeDecaps(sk);
  ASSERT_NE(decaps, nullptr);

  std::vector<std::uint8_t> ct(kCt);
  std::vector<std::uint8_t> ssEncaps(kSs);
  ASSERT_TRUE(encaps->encapsulate(ct, ssEncaps));

  auto corruptCt = ct;
  corruptCt[0] ^= 0x01;

  std::vector<std::uint8_t> ssCorrupt(kSs);
  // ML-KEM uses implicit rejection
  ASSERT_TRUE(decaps->decapsulate(corruptCt, ssCorrupt));
  EXPECT_NE(ssEncaps, ssCorrupt);
}

// Test 6: Size queries return correct values
TEST(MlKem768AlgoTest, SizeQueries) {
  auto primitive = primitives::kem::mlkem768::make();
  ASSERT_NE(primitive, nullptr);

  std::vector<std::uint8_t> sk(kSk);
  std::vector<std::uint8_t> pk(kPk);
  ASSERT_TRUE(primitive->generateKeyPair(sk, pk));

  auto encaps = makeEncaps(pk);
  ASSERT_NE(encaps, nullptr);
  EXPECT_EQ(encaps->ciphertextSize(), kCt);
  EXPECT_EQ(encaps->sharedSecretSize(), kSs);

  auto decaps = makeDecaps(sk);
  ASSERT_NE(decaps, nullptr);
  EXPECT_EQ(decaps->ciphertextSize(), kCt);
  EXPECT_EQ(decaps->sharedSecretSize(), kSs);
}

// Test 7: Wrong key decaps produces different shared secret
TEST(MlKem768AlgoTest, WrongKeyDecapsDifferentSecret) {
  auto primitive = primitives::kem::mlkem768::make();
  ASSERT_NE(primitive, nullptr);

  std::vector<std::uint8_t> sk1(kSk);
  std::vector<std::uint8_t> pk1(kPk);
  ASSERT_TRUE(primitive->generateKeyPair(sk1, pk1));

  std::vector<std::uint8_t> sk2(kSk);
  std::vector<std::uint8_t> pk2(kPk);
  ASSERT_TRUE(primitive->generateKeyPair(sk2, pk2));

  auto encaps = makeEncaps(pk1);
  ASSERT_NE(encaps, nullptr);

  auto decaps = makeDecaps(sk2);
  ASSERT_NE(decaps, nullptr);

  std::vector<std::uint8_t> ct(kCt);
  std::vector<std::uint8_t> ssEncaps(kSs);
  ASSERT_TRUE(encaps->encapsulate(ct, ssEncaps));

  std::vector<std::uint8_t> ssWrong(kSs);
  // ML-KEM implicit rejection: decaps succeeds but produces different secret
  ASSERT_TRUE(decaps->decapsulate(ct, ssWrong));
  EXPECT_NE(ssEncaps, ssWrong);
}

} // namespace
} // namespace cryptz::algos::kem::mlkem768
