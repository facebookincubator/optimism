// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/hpke/HpkeSealKeyStates.h"

#include <cstdint>
#include <vector>

#include <gtest/gtest.h>

#include "xsec_crypto/cryptz/cpp/algos/hpke/hpke-x25519-sha256-aes128gcm/HpkeSealX25519Sha256Aes128Gcm.h"
#include "xsec_crypto/cryptz/cpp/common/CryptoException.h"
#include "xsec_crypto/cryptz/cpp/utils/X25519TestHelpers.h"

namespace cryptz {
namespace {

using util::generateX25519Keypair;

IHpkeSealKeyStates::Key makeKey(std::vector<std::uint8_t> header) {
  auto kp = generateX25519Keypair();
  std::vector<std::uint8_t> pk(kp.pk.begin(), kp.pk.end());
  return {std::move(header), algos::hpke::x25519sha256aes128gcm::makeSeal(pk)};
}

TEST(HpkeSealKeyStatesTest, GetCurrentKeyReturnsCorrectKeyForDifferentIndices) {
  std::vector<IHpkeSealKeyStates::Key> keys;
  keys.push_back(makeKey({0x01}));
  keys.push_back(makeKey({0x02}));

  HpkeSealKeyStates states0(std::move(keys), 0);
  auto* current0 = states0.getCurrentKey();
  ASSERT_NE(current0, nullptr);
  EXPECT_EQ(current0->first, std::vector<std::uint8_t>{0x01});

  std::vector<IHpkeSealKeyStates::Key> keys2;
  keys2.push_back(makeKey({0x01}));
  keys2.push_back(makeKey({0x02}));

  HpkeSealKeyStates states1(std::move(keys2), 1);
  auto* current1 = states1.getCurrentKey();
  ASSERT_NE(current1, nullptr);
  EXPECT_EQ(current1->first, std::vector<std::uint8_t>{0x02});
}

TEST(HpkeSealKeyStatesTest, ConstructorThrowsOnIndexOutOfRange) {
  std::vector<IHpkeSealKeyStates::Key> keys;
  keys.push_back(makeKey({0x01}));

  EXPECT_THROW(
      HpkeSealKeyStates(std::move(keys), 1), CryptoInitializationException);
}

TEST(HpkeSealKeyStatesTest, ConstructorThrowsOnEmptyKeys) {
  std::vector<IHpkeSealKeyStates::Key> keys;

  EXPECT_THROW(
      HpkeSealKeyStates(std::move(keys), 0), CryptoInitializationException);
}

TEST(HpkeSealKeyStatesTest, SingleKeySuccess) {
  std::vector<IHpkeSealKeyStates::Key> keys;
  keys.push_back(makeKey({0xAA, 0xBB}));

  HpkeSealKeyStates states(std::move(keys), 0);

  auto* current = states.getCurrentKey();
  ASSERT_NE(current, nullptr);
  EXPECT_EQ(current->first, (std::vector<std::uint8_t>{0xAA, 0xBB}));
}

} // namespace
} // namespace cryptz
