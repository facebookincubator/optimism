// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/ecdh/EcdhCryptoFactory.h"

#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "xsec_crypto/cryptz/cpp/common/CryptoException.h"
#include "xsec_crypto/cryptz/cpp/common/IKeysetLoader.h"
#include "xsec_crypto/cryptz/cpp/ecdh/EcdhConstants.h"
#include "xsec_crypto/cryptz/cpp/logging/MockEcdhCryptoLogger.h"
#include "xsec_crypto/cryptz/cpp/memory/SecureBytes.h"
#include "xsec_crypto/cryptz/cpp/primitives/ecdh/Ecdh.h"
#include "xsec_crypto/cryptz/cpp/primitives/ecdh/p256/P256.h"

using namespace ::testing;

namespace cryptz {
namespace {

struct AlgoConfig {
  std::string_view algorithm;
  std::size_t privateKeySize;
  std::size_t publicKeySize;
  std::size_t sharedSecretSize;
  std::unique_ptr<primitives::ecdh::Ecdh> (*makePrimitive)() noexcept;
};

constexpr AlgoConfig kP256{
    .algorithm = kEcdhP256,
    .privateKeySize = 32,
    .publicKeySize = 65,
    .sharedSecretSize = 32,
    .makePrimitive = &primitives::ecdh::p256::make,
};

struct KeyPair {
  memory::SecureBytes privateKey;
  std::vector<std::uint8_t> publicKey;
};

KeyPair generateKeyPair(const AlgoConfig& algo = kP256) {
  KeyPair pair{
      .privateKey = memory::SecureBytes(algo.privateKeySize),
      .publicKey = std::vector<std::uint8_t>(algo.publicKeySize)};
  auto primitive = algo.makePrimitive();
  EXPECT_NE(primitive, nullptr);
  EXPECT_TRUE(primitive->generateKeyPair(pair.privateKey, pair.publicKey));
  return pair;
}

std::vector<std::uint8_t> getPeerSharedSecret(
    std::span<const std::uint8_t> peerPrivateKey,
    std::span<const std::uint8_t> publicKey,
    const AlgoConfig& algo = kP256) {
  std::vector<std::uint8_t> secret(algo.sharedSecretSize);
  auto primitive = algo.makePrimitive();
  EXPECT_NE(primitive, nullptr);
  EXPECT_TRUE(primitive->dh(peerPrivateKey, publicKey, secret));
  return secret;
}

Key makeKey(
    const memory::SecureBytes& privateKey,
    std::vector<std::uint8_t> prefix,
    const AlgoConfig& algo = kP256) {
  return Key{
      .algorithm = std::string(algo.algorithm),
      .keyBytes = privateKey,
      .prefix = std::move(prefix),
  };
}

std::unique_ptr<Keyset> makeKeyset(
    std::vector<Key> keys,
    std::uint32_t primaryIndex = 0) {
  return std::make_unique<Keyset>(Keyset{std::move(keys), primaryIndex});
}

std::vector<std::uint8_t> toVector(const memory::SecureBytes& bytes) {
  return {bytes.begin(), bytes.end()};
}

class MockKeysetLoader : public IKeysetLoader {
 public:
  MOCK_METHOD(
      std::unique_ptr<Keyset>,
      load,
      (std::string_view identifier),
      (override));
};

TEST(EcdhCryptoFactoryTest, MakeCallsLoaderWithIdentifier) {
  auto self = generateKeyPair();
  auto peer = generateKeyPair();
  std::vector<std::uint8_t> prefix{0x43, 0x01, 0x01};

  auto mockLoader = std::make_unique<StrictMock<MockKeysetLoader>>();
  EXPECT_CALL(*mockLoader, load(std::string_view("TEST_PROJECT_1")))
      .WillOnce([&](std::string_view) {
        std::vector<Key> keys;
        keys.push_back(makeKey(self.privateKey, prefix));
        return makeKeyset(std::move(keys));
      });

  EcdhCryptoFactory factory(std::move(mockLoader));
  auto crypto = factory.make("TEST_PROJECT_1");

  EXPECT_EQ(
      toVector(crypto->computeSharedSecret(peer.publicKey, prefix)),
      getPeerSharedSecret(peer.privateKey, self.publicKey));
}

TEST(EcdhCryptoFactoryTest, MakeMultipleProjects) {
  auto first = generateKeyPair();
  auto second = generateKeyPair();
  auto peer = generateKeyPair();
  std::vector<std::uint8_t> prefix{0x43, 0x01, 0x01};

  auto mockLoader = std::make_unique<StrictMock<MockKeysetLoader>>();
  EXPECT_CALL(*mockLoader, load(std::string_view("TEST_PROJECT_1")))
      .WillOnce([&](std::string_view) {
        std::vector<Key> keys;
        keys.push_back(makeKey(first.privateKey, prefix));
        return makeKeyset(std::move(keys));
      });
  EXPECT_CALL(*mockLoader, load(std::string_view("TEST_PROJECT_2")))
      .WillOnce([&](std::string_view) {
        std::vector<Key> keys;
        keys.push_back(makeKey(second.privateKey, prefix));
        return makeKeyset(std::move(keys));
      });

  EcdhCryptoFactory factory(std::move(mockLoader));
  auto cryptoFirst = factory.make("TEST_PROJECT_1");
  auto cryptoSecond = factory.make("TEST_PROJECT_2");

  EXPECT_EQ(
      toVector(cryptoFirst->computeSharedSecret(peer.publicKey, prefix)),
      getPeerSharedSecret(peer.privateKey, first.publicKey));
  EXPECT_EQ(
      toVector(cryptoSecond->computeSharedSecret(peer.publicKey, prefix)),
      getPeerSharedSecret(peer.privateKey, second.publicKey));
}

TEST(EcdhCryptoFactoryTest, MakeWithKeyset) {
  auto first = generateKeyPair();
  auto second = generateKeyPair();
  auto peer = generateKeyPair();
  std::vector<std::uint8_t> firstPrefix{0x43, 0x01, 0x01};
  std::vector<std::uint8_t> secondPrefix{0x43, 0x01, 0x02};

  std::vector<Key> keys;
  keys.push_back(makeKey(first.privateKey, firstPrefix));
  keys.push_back(makeKey(second.privateKey, secondPrefix));

  EcdhCryptoFactory factory(nullptr);
  auto crypto = factory.make(makeKeyset(std::move(keys), 1));

  EXPECT_EQ(
      toVector(crypto->computeSharedSecret(peer.publicKey, firstPrefix)),
      getPeerSharedSecret(peer.privateKey, first.publicKey));
  EXPECT_EQ(
      toVector(crypto->computeSharedSecret(peer.publicKey, secondPrefix)),
      getPeerSharedSecret(peer.privateKey, second.publicKey));
}

TEST(EcdhCryptoFactoryTest, MakePassesLoggerToCrypto) {
  auto self = generateKeyPair();
  auto peer = generateKeyPair();
  std::vector<std::uint8_t> prefix{0x43, 0x01, 0x01};

  std::vector<Key> keys;
  keys.push_back(makeKey(self.privateKey, prefix));

  auto logger = std::make_unique<StrictMock<MockEcdhCryptoLogger>>();
  auto* mock = logger.get();
  EXPECT_CALL(*mock, logComputeSharedSecretSuccess(_)).Times(1);

  EcdhCryptoFactory factory(nullptr);
  auto crypto = factory.make(makeKeyset(std::move(keys)), std::move(logger));

  crypto->computeSharedSecret(peer.publicKey, prefix);
}

TEST(EcdhCryptoFactoryTest, UnknownAlgorithmKeysetRejected) {
  auto self = generateKeyPair();
  std::vector<Key> keys;
  keys.push_back(
      Key{
          .algorithm = "x25519",
          .keyBytes = self.privateKey,
          .prefix = {0x01},
      });

  EcdhCryptoFactory factory(nullptr);
  EXPECT_THROW(
      factory.make(makeKeyset(std::move(keys))), CryptoInitializationException);
}

TEST(EcdhCryptoFactoryTest, InvalidScalarKeysetRejected) {
  std::vector<Key> keys;
  keys.push_back(
      makeKey(memory::SecureBytes(kP256.privateKeySize, 0x00), {0x01}));

  EcdhCryptoFactory factory(nullptr);
  EXPECT_THROW(
      factory.make(makeKeyset(std::move(keys))), CryptoInitializationException);
}

TEST(EcdhCryptoFactoryTest, NullKeysetThrows) {
  EcdhCryptoFactory factory(nullptr);
  EXPECT_THROW(factory.make(std::unique_ptr<Keyset>(nullptr)), CryptoException);
}

TEST(EcdhCryptoFactoryTest, NullLoaderThrowsWhenLoadingByIdentifier) {
  EcdhCryptoFactory factory(nullptr);
  EXPECT_THROW(factory.make("TEST_PROJECT_1"), CryptoException);
}

TEST(EcdhCryptoFactoryTest, PrimaryIndexOutOfRangeThrows) {
  auto self = generateKeyPair();
  std::vector<Key> keys;
  keys.push_back(makeKey(self.privateKey, {0x01}));

  EcdhCryptoFactory factory(nullptr);
  EXPECT_THROW(
      factory.make(makeKeyset(std::move(keys), 1)),
      CryptoInitializationException);
}

} // namespace
} // namespace cryptz
