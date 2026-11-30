// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/aead/AeadKeyStates.h"

#include <gtest/gtest.h>
#include <openssl/rand.h>
#include <cstdint>
#include <vector>

#include "xsec_crypto/cryptz/cpp/algos/aead/aes256gcm/Aes256Gcm.h"
#include "xsec_crypto/cryptz/cpp/common/CryptoException.h"

namespace cryptz {
namespace {

IAeadKeyStates::Key makeKey(std::vector<std::uint8_t> header) {
  std::vector<std::uint8_t> rawKey(32);
  RAND_bytes(rawKey.data(), static_cast<int>(rawKey.size()));
  return {
      .header = std::move(header),
      .aead = algos::aead::aes256gcm::make(rawKey),
      .algo = "aes-256-gcm",
  };
}

TEST(AeadKeyStatesTest, GetCurrentKeySuccess) {
  std::vector<IAeadKeyStates::Key> keys;
  keys.push_back(makeKey({0x01}));
  keys.push_back(makeKey({0x02}));

  AeadKeyStates states(std::move(keys), 0 /* currentKeyIndex */);

  const IAeadKeyStates::Key* current = states.getCurrentKey();
  ASSERT_NE(current, nullptr);
  const std::vector<std::uint8_t> expectedHeader{0x01};
  EXPECT_EQ(current->header, expectedHeader);

  // Now, use the same keys but with index 1 as the "current" key.
  std::vector<IAeadKeyStates::Key> keys2;
  keys2.push_back(makeKey({0x01}));
  keys2.push_back(makeKey({0x02}));

  AeadKeyStates states2(std::move(keys2), 1 /* currentKeyIndex */);

  const IAeadKeyStates::Key* current2 = states2.getCurrentKey();
  ASSERT_NE(current2, nullptr);
  const std::vector<std::uint8_t> expectedHeader2{0x02};
  EXPECT_EQ(current2->header, expectedHeader2);
}

TEST(AeadKeyStatesTest, GetKeysSuccess) {
  std::vector<IAeadKeyStates::Key> keys;
  keys.push_back(makeKey({0x01}));
  keys.push_back(makeKey({0x02}));
  keys.push_back(makeKey({0x03}));

  AeadKeyStates states(std::move(keys), 0 /* currentKeyIndex */);

  const auto& allKeys = states.getKeys();
  ASSERT_EQ(allKeys.size(), 3);
  const std::vector<std::uint8_t> h1{0x01}, h2{0x02}, h3{0x03};
  EXPECT_EQ(allKeys[0].header, h1);
  EXPECT_EQ(allKeys[1].header, h2);
  EXPECT_EQ(allKeys[2].header, h3);
}

TEST(AeadKeyStatesTest, ConstructorThrowsOnIndexOutOfRange) {
  std::vector<IAeadKeyStates::Key> keys;
  keys.push_back(makeKey({0x01}));

  EXPECT_THROW(
      AeadKeyStates(std::move(keys), 1 /* currentKeyIndex */),
      CryptoInitializationException);
}

TEST(AeadKeyStatesTest, ConstructorThrowsOnEmptyKeys) {
  std::vector<IAeadKeyStates::Key> keys;

  EXPECT_THROW(
      AeadKeyStates(std::move(keys), 0 /* currentKeyIndex */),
      CryptoInitializationException);
}

TEST(AeadKeyStatesTest, SingleKeySuccess) {
  std::vector<IAeadKeyStates::Key> keys;
  keys.push_back(makeKey({0xAA, 0xBB}));

  AeadKeyStates states(std::move(keys), 0 /* currentKeyIndex */);

  const IAeadKeyStates::Key* current = states.getCurrentKey();
  ASSERT_NE(current, nullptr);
  const std::vector<std::uint8_t> expectedHeader{0xAA, 0xBB};
  EXPECT_EQ(current->header, expectedHeader);
  EXPECT_EQ(states.getKeys().size(), 1);
}

} // namespace
} // namespace cryptz
