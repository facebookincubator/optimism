// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/hpke/HpkeSealCrypto.h"

#include <algorithm>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <vector>

#include <gtest/gtest.h>

#include "xsec_crypto/cryptz/cpp/algos/hpke/hpke-x25519-sha256-aes128gcm/HpkeOpenX25519Sha256Aes128Gcm.h"
#include "xsec_crypto/cryptz/cpp/algos/hpke/hpke-x25519-sha256-aes128gcm/HpkeSealX25519Sha256Aes128Gcm.h"
#include "xsec_crypto/cryptz/cpp/common/CryptoException.h"
#include "xsec_crypto/cryptz/cpp/hpke/HpkeOpenCrypto.h"
#include "xsec_crypto/cryptz/cpp/hpke/HpkeOpenKeyStates.h"
#include "xsec_crypto/cryptz/cpp/hpke/HpkeSealKeyStates.h"
#include "xsec_crypto/cryptz/cpp/hpke/IHpkeSealKeyStates.h"
#include "xsec_crypto/cryptz/cpp/utils/X25519TestHelpers.h"

namespace cryptz {
namespace {

using util::generateX25519Keypair;

// Mock IHpkeSealKeyStates that returns nullptr from getCurrentKey()
class NullKeyStates : public IHpkeSealKeyStates {
 public:
  const Key* getCurrentKey() override {
    return nullptr;
  }
};

std::unique_ptr<HpkeSealCrypto> makeSealCrypto(
    std::vector<std::uint8_t> header,
    std::span<const std::uint8_t> pk) {
  auto seal = algos::hpke::x25519sha256aes128gcm::makeSeal(pk);
  std::vector<IHpkeSealKeyStates::Key> keys;
  keys.emplace_back(std::move(header), std::move(seal));
  auto keyStates = std::make_unique<HpkeSealKeyStates>(std::move(keys), 0);
  return std::make_unique<HpkeSealCrypto>(std::move(keyStates));
}

std::unique_ptr<HpkeOpenCrypto> makeOpenCrypto(
    std::vector<std::uint8_t> header,
    std::span<const std::uint8_t> sk) {
  auto open = algos::hpke::x25519sha256aes128gcm::makeOpen(sk);
  std::vector<IHpkeOpenKeyStates::Key> keys;
  keys.emplace_back(std::move(header), std::move(open));
  auto keyStates = std::make_unique<HpkeOpenKeyStates>(std::move(keys));
  return std::make_unique<HpkeOpenCrypto>(std::move(keyStates));
}

TEST(HpkeSealCryptoTest, SealOpenRoundTrip) {
  auto kp = generateX25519Keypair();
  std::vector<std::uint8_t> header{0x01, 0x02};

  auto sealer = makeSealCrypto(header, kp.pk);
  auto opener = makeOpenCrypto(header, kp.sk);

  std::vector<std::uint8_t> plaintext{'H', 'e', 'l', 'l', 'o'};
  std::vector<std::uint8_t> info{0x10, 0x20};
  std::vector<std::uint8_t> aad{0xAA, 0xBB};

  auto ciphertext = sealer->seal(plaintext, info, aad);
  auto decrypted = opener->open(ciphertext, info, aad);

  EXPECT_EQ(decrypted, plaintext);
}

TEST(HpkeSealCryptoTest, SealOpenStringRoundTrip) {
  auto kp = generateX25519Keypair();
  std::vector<std::uint8_t> header{0x01};

  auto sealer = makeSealCrypto(header, kp.pk);
  auto opener = makeOpenCrypto(header, kp.sk);

  auto ciphertext = sealer->seal("Hello, World!", "info", "aad");
  auto decrypted = opener->open(ciphertext, "info", "aad");

  EXPECT_EQ(decrypted, "Hello, World!");
}

TEST(HpkeSealCryptoTest, EmptyInputsRoundtrip) {
  auto kp = generateX25519Keypair();
  std::vector<std::uint8_t> header{0x01};

  auto sealer = makeSealCrypto(header, kp.pk);
  auto opener = makeOpenCrypto(header, kp.sk);

  std::vector<std::uint8_t> plaintext;
  std::vector<std::uint8_t> info;
  std::vector<std::uint8_t> aad;

  auto ciphertext = sealer->seal(plaintext, info, aad);
  auto decrypted = opener->open(ciphertext, info, aad);

  EXPECT_EQ(decrypted, plaintext);
}

TEST(HpkeSealCryptoTest, EmptyInputsStringRoundTrip) {
  auto kp = generateX25519Keypair();
  std::vector<std::uint8_t> header{0x01};

  auto sealer = makeSealCrypto(header, kp.pk);
  auto opener = makeOpenCrypto(header, kp.sk);

  auto ciphertext =
      sealer->seal("" /* plaintext */, "" /* info */, "" /* aad */);
  auto decrypted = opener->open(ciphertext, "" /* info */, "" /* aad */);

  EXPECT_EQ(decrypted, "");
}

TEST(HpkeSealCryptoTest, CiphertextStartsWithHeader) {
  auto kp = generateX25519Keypair();
  std::vector<std::uint8_t> header{0xCA, 0xFE};

  auto sealer = makeSealCrypto(header, kp.pk);

  std::vector<std::uint8_t> plaintext{'t', 'e', 's', 't'};
  std::vector<std::uint8_t> info;
  std::vector<std::uint8_t> aad;

  auto ciphertext = sealer->seal(plaintext, info, aad);

  ASSERT_GE(ciphertext.size(), header.size());
  EXPECT_TRUE(std::equal(header.begin(), header.end(), ciphertext.begin()));
}

TEST(HpkeSealCryptoTest, CiphertextHasCorrectSize) {
  auto kp = generateX25519Keypair();
  std::vector<std::uint8_t> header{0xCA, 0xFE};

  auto sealer = makeSealCrypto(header, kp.pk);

  std::vector<std::uint8_t> plaintext{'H', 'e', 'l', 'l', 'o'};
  std::vector<std::uint8_t> info;
  std::vector<std::uint8_t> aad;

  auto ciphertext = sealer->seal(plaintext, info, aad);

  // X25519-SHA256-AES128GCM: encapsulatedKeySize=32, tagSize=16
  constexpr std::size_t kEncLen = 32;
  constexpr std::size_t kTagLen = 16;
  EXPECT_EQ(
      ciphertext.size(), header.size() + kEncLen + plaintext.size() + kTagLen);
}

TEST(HpkeSealCryptoTest, SealProducesDifferentCiphertexts) {
  auto kp = generateX25519Keypair();
  std::vector<std::uint8_t> header{0x01};

  auto sealer = makeSealCrypto(header, kp.pk);

  std::vector<std::uint8_t> plaintext{'t', 'e', 's', 't'};
  std::vector<std::uint8_t> info;
  std::vector<std::uint8_t> aad;

  auto ct1 = sealer->seal(plaintext, info, aad);
  auto ct2 = sealer->seal(plaintext, info, aad);

  EXPECT_NE(ct1, ct2);
}

TEST(HpkeSealCryptoTest, ConstructorThrowsOnNullKeyStates) {
  EXPECT_THROW(HpkeSealCrypto(nullptr), CryptoInitializationException);
}

TEST(HpkeSealCryptoTest, ConstructorThrowsOnNullLogger) {
  auto kp = generateX25519Keypair();
  auto seal = algos::hpke::x25519sha256aes128gcm::makeSeal(kp.pk);
  std::vector<IHpkeSealKeyStates::Key> keys;
  keys.emplace_back(std::vector<std::uint8_t>{0x01}, std::move(seal));
  auto keyStates = std::make_unique<HpkeSealKeyStates>(
      std::move(keys), 0 /* currentKeyIndex */);
  EXPECT_THROW(
      HpkeSealCrypto(std::move(keyStates), nullptr),
      CryptoInitializationException);
}

TEST(HpkeSealCryptoTest, SealThrowsWhenNoCurrentKey) {
  auto keyStates = std::make_unique<NullKeyStates>();
  HpkeSealCrypto sealer(std::move(keyStates));

  std::vector<std::uint8_t> plaintext{'t', 'e', 's', 't'};
  std::vector<std::uint8_t> info;
  std::vector<std::uint8_t> aad;

  EXPECT_THROW(sealer.seal(plaintext, info, aad), CryptoException);
}

TEST(HpkeSealCryptoTest, SealStringThrowsWhenNoCurrentKey) {
  auto keyStates = std::make_unique<NullKeyStates>();
  HpkeSealCrypto sealer(std::move(keyStates));

  EXPECT_THROW(sealer.seal("test", "info", "aad"), CryptoException);
}
} // namespace
} // namespace cryptz
