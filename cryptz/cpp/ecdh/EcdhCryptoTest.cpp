// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/ecdh/EcdhCrypto.h"

#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "xsec_crypto/cryptz/cpp/algos/ecdh/p256/EcdhP256.h"
#include "xsec_crypto/cryptz/cpp/common/CryptoException.h"
#include "xsec_crypto/cryptz/cpp/ecdh/EcdhKeyStates.h"
#include "xsec_crypto/cryptz/cpp/ecdh/IEcdhKeyStates.h"
#include "xsec_crypto/cryptz/cpp/logging/IEcdhCryptoLogger.h"
#include "xsec_crypto/cryptz/cpp/primitives/ecdh/p256/P256.h"

using namespace ::testing;

namespace cryptz {
namespace {

constexpr std::string_view kAlgo = "ecdh-p256";
constexpr std::size_t kPrivateKeySize = 32;
constexpr std::size_t kPublicKeySize = 65;
constexpr std::size_t kSharedSecretSize = 32;

struct KeyPair {
  std::vector<std::uint8_t> privateKey;
  std::vector<std::uint8_t> publicKey;
};

KeyPair generateKeyPair() {
  KeyPair pair{
      .privateKey = std::vector<std::uint8_t>(kPrivateKeySize),
      .publicKey = std::vector<std::uint8_t>(kPublicKeySize)};
  auto primitive = primitives::ecdh::p256::make();
  EXPECT_NE(primitive, nullptr);
  EXPECT_TRUE(primitive->generateKeyPair(pair.privateKey, pair.publicKey));
  return pair;
}

/**
 * Runs the peer's half of the exchange through the primitive.
 */
std::vector<std::uint8_t> peerSharedSecret(
    std::span<const std::uint8_t> peerPrivateKey,
    std::span<const std::uint8_t> selfPublicKey) {
  std::vector<std::uint8_t> secret(kSharedSecretSize);
  auto primitive = primitives::ecdh::p256::make();
  EXPECT_NE(primitive, nullptr);
  EXPECT_TRUE(primitive->dh(peerPrivateKey, selfPublicKey, secret));
  return secret;
}

IEcdhKeyStates::Key makeKey(
    std::vector<std::uint8_t> keyPrefix,
    std::span<const std::uint8_t> privateKey) {
  return IEcdhKeyStates::Key{
      .keyPrefix = std::move(keyPrefix),
      .ecdh = algos::ecdh::p256::make(privateKey),
      .algo = std::string(kAlgo),
  };
}

std::unique_ptr<EcdhCrypto> makeCrypto(std::vector<IEcdhKeyStates::Key> keys) {
  return std::make_unique<EcdhCrypto>(std::make_unique<EcdhKeyStates>(
      std::move(keys), 0 /* currentKeyIndex */));
}

std::vector<std::uint8_t> toVector(const memory::SecureBytes& bytes) {
  return {bytes.begin(), bytes.end()};
}

TEST(EcdhCryptoTest, ComputeSharedSecretMatchesPeer) {
  auto self = generateKeyPair();
  auto peer = generateKeyPair();
  std::vector<std::uint8_t> keyPrefix{0x01, 0x02};

  std::vector<IEcdhKeyStates::Key> keys;
  keys.push_back(makeKey(keyPrefix, self.privateKey));
  auto crypto = makeCrypto(std::move(keys));

  auto secret = crypto->computeSharedSecret(peer.publicKey, keyPrefix);

  EXPECT_EQ(
      toVector(secret), peerSharedSecret(peer.privateKey, self.publicKey));
}

TEST(EcdhCryptoTest, SelectsKeyByPrefix) {
  auto first = generateKeyPair();
  auto second = generateKeyPair();
  auto peer = generateKeyPair();
  std::vector<std::uint8_t> firstPrefix{0x01};
  std::vector<std::uint8_t> secondPrefix{0x02};

  std::vector<IEcdhKeyStates::Key> keys;
  keys.push_back(makeKey(firstPrefix, first.privateKey));
  keys.push_back(makeKey(secondPrefix, second.privateKey));
  auto crypto = makeCrypto(std::move(keys));

  EXPECT_EQ(
      toVector(crypto->computeSharedSecret(peer.publicKey, firstPrefix)),
      peerSharedSecret(peer.privateKey, first.publicKey));
  EXPECT_EQ(
      toVector(crypto->computeSharedSecret(peer.publicKey, secondPrefix)),
      peerSharedSecret(peer.privateKey, second.publicKey));
}

TEST(EcdhCryptoTest, DuplicatePrefixesAreRejectedBeforeAnyLookup) {
  auto first = generateKeyPair();
  auto second = generateKeyPair();
  std::vector<std::uint8_t> keyPrefix{0x07};

  std::vector<IEcdhKeyStates::Key> keys;
  keys.push_back(makeKey(keyPrefix, first.privateKey));
  keys.push_back(makeKey(keyPrefix, second.privateKey));

  EXPECT_THROW(makeCrypto(std::move(keys)), CryptoInitializationException);
}

TEST(EcdhCryptoTest, UnknownPrefixThrowsMissingKey) {
  auto self = generateKeyPair();
  auto peer = generateKeyPair();

  std::vector<IEcdhKeyStates::Key> keys;
  keys.push_back(makeKey({0x01}, self.privateKey));
  auto crypto = makeCrypto(std::move(keys));

  std::vector<std::uint8_t> unknownPrefix{0x02};
  EXPECT_THROW(
      crypto->computeSharedSecret(peer.publicKey, unknownPrefix),
      CryptoMissingKeyException);
}

TEST(EcdhCryptoTest, EmptyPrefixThrowsMissingKey) {
  auto self = generateKeyPair();
  auto peer = generateKeyPair();

  std::vector<IEcdhKeyStates::Key> keys;
  keys.push_back(makeKey({0x01}, self.privateKey));
  auto crypto = makeCrypto(std::move(keys));

  EXPECT_THROW(
      crypto->computeSharedSecret(peer.publicKey, {}),
      CryptoMissingKeyException);
}

TEST(EcdhCryptoTest, MalformedPeerPublicKeyThrowsInvalidInput) {
  auto self = generateKeyPair();
  std::vector<std::uint8_t> keyPrefix{0x01};

  std::vector<IEcdhKeyStates::Key> keys;
  keys.push_back(makeKey(keyPrefix, self.privateKey));
  auto crypto = makeCrypto(std::move(keys));

  std::vector<std::uint8_t> notAPoint(kPublicKeySize, 0xFF);
  EXPECT_THROW(
      crypto->computeSharedSecret(notAPoint, keyPrefix),
      CryptoInvalidInputException);
}

TEST(EcdhCryptoTest, ShortPeerPublicKeyThrowsInvalidInput) {
  auto self = generateKeyPair();
  std::vector<std::uint8_t> keyPrefix{0x01};

  std::vector<IEcdhKeyStates::Key> keys;
  keys.push_back(makeKey(keyPrefix, self.privateKey));
  auto crypto = makeCrypto(std::move(keys));

  std::vector<std::uint8_t> tooShort{0x04, 0x01, 0x02};
  EXPECT_THROW(
      crypto->computeSharedSecret(tooShort, keyPrefix),
      CryptoInvalidInputException);
}

TEST(EcdhCryptoTest, ConstructorThrowsOnNullKeyStates) {
  EXPECT_THROW(EcdhCrypto(nullptr), CryptoInitializationException);
}

TEST(EcdhCryptoTest, ConstructorThrowsOnNullLogger) {
  auto self = generateKeyPair();
  std::vector<IEcdhKeyStates::Key> keys;
  keys.push_back(makeKey({0x01}, self.privateKey));

  EXPECT_THROW(
      EcdhCrypto(
          std::make_unique<EcdhKeyStates>(
              std::move(keys), 0 /* currentKeyIndex */),
          std::unique_ptr<IEcdhCryptoLogger>(nullptr)),
      CryptoInitializationException);
}

} // namespace
} // namespace cryptz
