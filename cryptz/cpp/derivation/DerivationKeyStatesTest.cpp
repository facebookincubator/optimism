// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/derivation/DerivationKeyStates.h"

#include <gtest/gtest.h>
#include <openssl/rand.h>
#include <cstdint>
#include <string>
#include <vector>

#include "xsec_crypto/cryptz/cpp/algos/aead/AeadAlgo.h"
#include "xsec_crypto/cryptz/cpp/algos/kdf/KdfImpl.h"
#include "xsec_crypto/cryptz/cpp/common/CryptoException.h"
#include "xsec_crypto/cryptz/cpp/derivation/DerivationConstants.h"

namespace cryptz {
namespace {

IDerivationKeyStates::Key makeKey(std::vector<std::uint8_t> header) {
  std::vector<std::uint8_t> rawKey(32);
  RAND_bytes(rawKey.data(), static_cast<int>(rawKey.size()));
  return {
      .header = std::move(header),
      .kdf = algos::kdf::makeHkdfSha256(
          rawKey, algos::aead::AeadAlgo::AES_256_GCM),
      .algo = std::string(kHkdfSha256Aes256Gcm),
  };
}

TEST(DerivationKeyStatesTest, GetCurrentKeyIdSuccess) {
  std::vector<IDerivationKeyStates::Key> keys;
  keys.push_back(makeKey({0x01}));
  keys.push_back(makeKey({0x02}));

  DerivationKeyStates states(std::move(keys), 0 /* currentKeyIndex */);

  auto currentIndex = states.getCurrentKeyIndex();
  EXPECT_EQ(currentIndex, 0);
  const auto& allKeys = states.getKeys();
  const std::vector<std::uint8_t> expectedHeader{0x01};
  EXPECT_EQ(allKeys[currentIndex].header, expectedHeader);

  std::vector<IDerivationKeyStates::Key> keys2;
  keys2.push_back(makeKey({0x01}));
  keys2.push_back(makeKey({0x02}));

  DerivationKeyStates states2(std::move(keys2), 1 /* currentKeyIndex */);

  auto currentIndex2 = states2.getCurrentKeyIndex();
  EXPECT_EQ(currentIndex2, 1);
  const auto& allKeys2 = states2.getKeys();
  const std::vector<std::uint8_t> expectedHeader2{0x02};
  EXPECT_EQ(allKeys2[currentIndex2].header, expectedHeader2);
}

TEST(DerivationKeyStatesTest, GetKeysSuccess) {
  std::vector<IDerivationKeyStates::Key> keys;
  keys.push_back(makeKey({0x01}));
  keys.push_back(makeKey({0x02}));
  keys.push_back(makeKey({0x03}));

  DerivationKeyStates states(std::move(keys), 0 /* currentKeyIndex */);

  const auto& allKeys = states.getKeys();
  ASSERT_EQ(allKeys.size(), 3);
  const std::vector<std::uint8_t> h1{0x01}, h2{0x02}, h3{0x03};
  EXPECT_EQ(allKeys[0].header, h1);
  EXPECT_EQ(allKeys[1].header, h2);
  EXPECT_EQ(allKeys[2].header, h3);
}

TEST(DerivationKeyStatesTest, ConstructorThrowsOnIndexOutOfRange) {
  std::vector<IDerivationKeyStates::Key> keys;
  keys.push_back(makeKey({0x01}));

  EXPECT_THROW(
      DerivationKeyStates(std::move(keys), 1 /* currentKeyIndex */),
      CryptoInitializationException);
}

TEST(DerivationKeyStatesTest, ConstructorThrowsOnEmptyKeys) {
  std::vector<IDerivationKeyStates::Key> keys;

  EXPECT_THROW(
      DerivationKeyStates(std::move(keys), 0 /* currentKeyIndex */),
      CryptoInitializationException);
}

TEST(DerivationKeyStatesTest, SingleKeySuccess) {
  std::vector<IDerivationKeyStates::Key> keys;
  keys.push_back(makeKey({0xAA, 0xBB}));

  DerivationKeyStates states(std::move(keys), 0 /* currentKeyIndex */);

  auto currentIndex = states.getCurrentKeyIndex();
  EXPECT_EQ(currentIndex, 0);
  const auto& allKeys = states.getKeys();
  const std::vector<std::uint8_t> expectedHeader{0xAA, 0xBB};
  EXPECT_EQ(allKeys[currentIndex].header, expectedHeader);
  EXPECT_EQ(allKeys.size(), 1);
}

} // namespace
} // namespace cryptz
