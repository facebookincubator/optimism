// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/ecdh/EcdhKeyStates.h"

#include <cstdint>
#include <vector>

#include <gtest/gtest.h>

#include "xsec_crypto/cryptz/cpp/algos/ecdh/p256/EcdhP256.h"
#include "xsec_crypto/cryptz/cpp/common/CryptoException.h"
#include "xsec_crypto/cryptz/cpp/primitives/ecdh/p256/P256.h"

namespace cryptz {
namespace {

constexpr std::size_t kPrivateKeySize = 32;
constexpr std::size_t kPublicKeySize = 65;

std::vector<std::uint8_t> generatePrivateKey() {
  std::vector<std::uint8_t> privateKey(kPrivateKeySize);
  std::vector<std::uint8_t> publicKey(kPublicKeySize);
  auto primitive = primitives::ecdh::p256::make();
  EXPECT_NE(primitive, nullptr);
  EXPECT_TRUE(primitive->generateKeyPair(privateKey, publicKey));
  return privateKey;
}

IEcdhKeyStates::Key makeKey(std::vector<std::uint8_t> keyPrefix) {
  return IEcdhKeyStates::Key{
      .keyPrefix = std::move(keyPrefix),
      .ecdh = algos::ecdh::p256::make(generatePrivateKey()),
      .algo = "ecdh-p256",
  };
}

TEST(EcdhKeyStatesTest, GetKeysSuccess) {
  std::vector<IEcdhKeyStates::Key> keys;
  keys.push_back(makeKey({0x01}));
  keys.push_back(makeKey({0x02}));

  EcdhKeyStates keyStates(std::move(keys), 0 /* currentKeyIndex */);

  const auto& stored = keyStates.getKeys();
  ASSERT_EQ(stored.size(), 2);
  EXPECT_EQ(stored[0].keyPrefix, std::vector<std::uint8_t>{0x01});
  EXPECT_EQ(stored[1].keyPrefix, std::vector<std::uint8_t>{0x02});
}

TEST(EcdhKeyStatesTest, GetCurrentKeySuccess) {
  std::vector<IEcdhKeyStates::Key> keys;
  keys.push_back(makeKey({0x01}));
  keys.push_back(makeKey({0x02}));

  EcdhKeyStates keyStates(std::move(keys), 1 /* currentKeyIndex */);

  const auto* current = keyStates.getCurrentKey();
  ASSERT_NE(current, nullptr);
  EXPECT_EQ(current->keyPrefix, std::vector<std::uint8_t>{0x02});
  EXPECT_EQ(current, &keyStates.getKeys()[1]);
}

TEST(EcdhKeyStatesTest, ThrowsOnCurrentKeyIndexOutOfRange) {
  std::vector<IEcdhKeyStates::Key> keys;
  keys.push_back(makeKey({0x01}));

  EXPECT_THROW(
      EcdhKeyStates(std::move(keys), 1 /* currentKeyIndex */),
      CryptoInitializationException);
}

TEST(EcdhKeyStatesTest, ThrowsOnEmptyKeys) {
  EXPECT_THROW(
      EcdhKeyStates({}, 0 /* currentKeyIndex */),
      CryptoInitializationException);
}

TEST(EcdhKeyStatesTest, ThrowsOnNullEcdh) {
  std::vector<IEcdhKeyStates::Key> keys;
  keys.push_back(
      IEcdhKeyStates::Key{
          .keyPrefix = {0x01},
          .ecdh = nullptr,
          .algo = "ecdh-p256",
      });

  EXPECT_THROW(
      EcdhKeyStates(std::move(keys), 0 /* currentKeyIndex */),
      CryptoInitializationException);
}

TEST(EcdhKeyStatesTest, ThrowsOnDuplicateKeyPrefix) {
  std::vector<IEcdhKeyStates::Key> keys;
  keys.push_back(makeKey({0x01}));
  keys.push_back(makeKey({0x02}));
  keys.push_back(makeKey({0x01}));

  EXPECT_THROW(
      EcdhKeyStates(std::move(keys), 0 /* currentKeyIndex */),
      CryptoInitializationException);
}

TEST(EcdhKeyStatesTest, SingleKeySuccess) {
  std::vector<IEcdhKeyStates::Key> keys;
  keys.push_back(makeKey({0xAA, 0xBB}));

  EcdhKeyStates keyStates(std::move(keys), 0 /* currentKeyIndex */);

  const auto* current = keyStates.getCurrentKey();
  ASSERT_NE(current, nullptr);
  const std::vector<std::uint8_t> expectedPrefix{0xAA, 0xBB};
  EXPECT_EQ(current->keyPrefix, expectedPrefix);
  EXPECT_EQ(keyStates.getKeys().size(), 1);
}

} // namespace
} // namespace cryptz
