// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/hpke/HpkeOpenKeyStates.h"

#include <cstdint>
#include <vector>

#include <gtest/gtest.h>

#include "xsec_crypto/cryptz/cpp/algos/hpke/hpke-x25519-sha256-aes128gcm/HpkeOpenX25519Sha256Aes128Gcm.h"
#include "xsec_crypto/cryptz/cpp/common/CryptoException.h"
#include "xsec_crypto/cryptz/cpp/utils/X25519TestHelpers.h"

namespace cryptz {
namespace {

using util::generateX25519Keypair;

IHpkeOpenKeyStates::Key makeKey(std::vector<std::uint8_t> header) {
  auto kp = generateX25519Keypair();
  std::vector<std::uint8_t> sk(kp.sk.begin(), kp.sk.end());
  return {std::move(header), algos::hpke::x25519sha256aes128gcm::makeOpen(sk)};
}

TEST(HpkeOpenKeyStatesTest, GetKeysReturnsAllKeysWithCorrectHeaders) {
  std::vector<IHpkeOpenKeyStates::Key> keys;
  keys.push_back(makeKey({0x01}));
  keys.push_back(makeKey({0x02}));
  keys.push_back(makeKey({0x03}));

  HpkeOpenKeyStates states(std::move(keys));

  const auto& allKeys = states.getKeys();
  std::vector<std::vector<std::uint8_t>> expectedHeaders = {
      {0x01}, {0x02}, {0x03}};
  std::vector<std::vector<std::uint8_t>> actualHeaders;
  for (const auto& key : allKeys) {
    actualHeaders.push_back(key.first);
  }
  EXPECT_EQ(actualHeaders, expectedHeaders);
}

TEST(HpkeOpenKeyStatesTest, ConstructorThrowsOnEmptyKeys) {
  std::vector<IHpkeOpenKeyStates::Key> keys;

  EXPECT_THROW(
      HpkeOpenKeyStates(std::move(keys)), CryptoInitializationException);
}

TEST(HpkeOpenKeyStatesTest, SingleKeySuccess) {
  std::vector<IHpkeOpenKeyStates::Key> keys;
  keys.push_back(makeKey({0xAA, 0xBB}));

  HpkeOpenKeyStates states(std::move(keys));

  const auto& allKeys = states.getKeys();
  ASSERT_EQ(allKeys.size(), 1);
  EXPECT_EQ(allKeys[0].first, (std::vector<std::uint8_t>{0xAA, 0xBB}));
}

} // namespace
} // namespace cryptz
