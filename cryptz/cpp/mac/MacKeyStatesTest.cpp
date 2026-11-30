// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/mac/MacKeyStates.h"

#include <gtest/gtest.h>
#include <openssl/rand.h>
#include <cstdint>
#include <vector>

#include "xsec_crypto/cryptz/cpp/algos/mac/hmac-sha256/HmacSha256.h"
#include "xsec_crypto/cryptz/cpp/common/CryptoException.h"

namespace cryptz {
namespace {

IMacKeyStates::Key makeKey(std::vector<std::uint8_t> header) {
  std::vector<std::uint8_t> rawKey(32);
  RAND_bytes(rawKey.data(), static_cast<int>(rawKey.size()));
  return {
      .header = std::move(header),
      .mac = algos::mac::hmac_sha256::make(rawKey),
      .algo = "hmac-sha256",
  };
}

TEST(MacKeyStatesTest, GetCurrentKeySuccess) {
  std::vector<IMacKeyStates::Key> keys;
  keys.push_back(makeKey({0x01}));
  keys.push_back(makeKey({0x02}));

  MacKeyStates states(std::move(keys), 0 /* currentKeyIndex */);

  auto* current = states.getCurrentKey();
  ASSERT_NE(current, nullptr);
  const std::vector<std::uint8_t> expectedHeader{0x01};
  EXPECT_EQ(current->header, expectedHeader);

  std::vector<IMacKeyStates::Key> keys2;
  keys2.push_back(makeKey({0x01}));
  keys2.push_back(makeKey({0x02}));

  MacKeyStates states2(std::move(keys2), 1 /* currentKeyIndex */);

  auto* current2 = states2.getCurrentKey();
  ASSERT_NE(current2, nullptr);
  const std::vector<std::uint8_t> expectedHeader2{0x02};
  EXPECT_EQ(current2->header, expectedHeader2);
}

TEST(MacKeyStatesTest, GetKeysSuccess) {
  std::vector<IMacKeyStates::Key> keys;
  keys.push_back(makeKey({0x01}));
  keys.push_back(makeKey({0x02}));
  keys.push_back(makeKey({0x03}));

  MacKeyStates states(std::move(keys), 0 /* currentKeyIndex */);

  const auto& allKeys = states.getKeys();
  ASSERT_EQ(allKeys.size(), 3);
  const std::vector<std::uint8_t> h1{0x01}, h2{0x02}, h3{0x03};
  EXPECT_EQ(allKeys[0].header, h1);
  EXPECT_EQ(allKeys[1].header, h2);
  EXPECT_EQ(allKeys[2].header, h3);
}

TEST(MacKeyStatesTest, ConstructorThrowsOnIndexOutOfRange) {
  std::vector<IMacKeyStates::Key> keys;
  keys.push_back(makeKey({0x01}));

  EXPECT_THROW(
      MacKeyStates(std::move(keys), 1 /* currentKeyIndex */),
      CryptoInitializationException);
}

TEST(MacKeyStatesTest, ConstructorThrowsOnEmptyKeys) {
  std::vector<IMacKeyStates::Key> keys;

  EXPECT_THROW(
      MacKeyStates(std::move(keys), 0 /* currentKeyIndex */),
      CryptoInitializationException);
}

TEST(MacKeyStatesTest, SingleKeySuccess) {
  std::vector<IMacKeyStates::Key> keys;
  keys.push_back(makeKey({0xAA, 0xBB}));

  MacKeyStates states(std::move(keys), 0 /* currentKeyIndex */);

  auto* current = states.getCurrentKey();
  ASSERT_NE(current, nullptr);
  const std::vector<std::uint8_t> expectedHeader{0xAA, 0xBB};
  EXPECT_EQ(current->header, expectedHeader);
  EXPECT_EQ(states.getKeys().size(), 1);
}

} // namespace
} // namespace cryptz
