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
#include <utility>
#include <vector>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "xsec_crypto/cryptz/cpp/algos/ecdh/p256/EcdhP256.h"
#include "xsec_crypto/cryptz/cpp/common/CryptoException.h"
#include "xsec_crypto/cryptz/cpp/ecdh/EcdhKeyStates.h"
#include "xsec_crypto/cryptz/cpp/ecdh/IEcdhKeyStates.h"
#include "xsec_crypto/cryptz/cpp/logging/IEcdhCryptoLogger.h"
#include "xsec_crypto/cryptz/cpp/logging/MockEcdhCryptoLogger.h"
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

// Helper: builds EcdhCrypto with a mock logger.
// Returns both the crypto and a raw pointer to the mock logger for setting
// expectations (the logger unique_ptr is moved into EcdhCrypto).
struct CryptoWithMock {
  std::unique_ptr<EcdhCrypto> crypto;
  MockEcdhCryptoLogger* mock;
};

CryptoWithMock makeCryptoWithLogger(
    std::vector<std::uint8_t> keyPrefix,
    std::span<const std::uint8_t> privateKey) {
  std::vector<IEcdhKeyStates::Key> keys;
  keys.push_back(
      IEcdhKeyStates::Key{
          .keyPrefix = std::move(keyPrefix),
          .ecdh = algos::ecdh::p256::make(privateKey),
          .algo = std::string(kAlgo),
      });
  auto keyStates =
      std::make_unique<EcdhKeyStates>(std::move(keys), 0 /* currentKeyIndex */);

  auto logger = std::make_unique<StrictMock<MockEcdhCryptoLogger>>();
  auto* mockPtr = logger.get();
  auto crypto =
      std::make_unique<EcdhCrypto>(std::move(keyStates), std::move(logger));
  return {std::move(crypto), mockPtr};
}

// std::span has no operator==, so the prefix is copied into a vector to be
// compared by value. (No ResultOf description: that overload needs GTest 1.12.)
auto SelfKeyPrefixIs(std::vector<std::uint8_t> expected) {
  return ResultOf(
      [](const auto& args) {
        return std::vector<std::uint8_t>(
            args.selfKeyPrefix.begin(), args.selfKeyPrefix.end());
      },
      std::move(expected));
}

TEST(EcdhCryptoLoggingTest, logComputeSharedSecretSuccess) {
  auto self = generateKeyPair();
  auto peer = generateKeyPair();
  std::vector<std::uint8_t> keyPrefix{0xAB, 0xCD};
  auto [crypto, mock] = makeCryptoWithLogger(keyPrefix, self.privateKey);

  EXPECT_CALL(
      *mock,
      logComputeSharedSecretSuccess(AllOf(
          SelfKeyPrefixIs(keyPrefix),
          Field(&EcdhSuccessArgs::algo, std::string(kAlgo)),
          Field(&EcdhSuccessArgs::peerPublicKeySize, kPublicKeySize),
          Field(&EcdhSuccessArgs::sharedSecretSize, kSharedSecretSize))))
      .Times(1);

  crypto->computeSharedSecret(peer.publicKey, keyPrefix);
}

TEST(EcdhCryptoLoggingTest, logComputeSharedSecretFailureWhenKeyMissing) {
  auto self = generateKeyPair();
  auto peer = generateKeyPair();
  auto [crypto, mock] = makeCryptoWithLogger({0x01}, self.privateKey);

  std::vector<std::uint8_t> unknownPrefix{0x02};
  EXPECT_CALL(
      *mock,
      logComputeSharedSecretFailure(AllOf(
          SelfKeyPrefixIs(unknownPrefix),
          Field(&EcdhFailureArgs::algo, IsEmpty()),
          Field(&EcdhFailureArgs::peerPublicKeySize, kPublicKeySize),
          Field(
              &EcdhFailureArgs::exceptionType,
              &typeid(CryptoMissingKeyException)))))
      .Times(1);

  EXPECT_THROW(
      crypto->computeSharedSecret(peer.publicKey, unknownPrefix),
      CryptoMissingKeyException);
}

TEST(EcdhCryptoLoggingTest, logComputeSharedSecretFailureWhenDerivationFails) {
  auto self = generateKeyPair();
  std::vector<std::uint8_t> keyPrefix{0x01};
  auto [crypto, mock] = makeCryptoWithLogger(keyPrefix, self.privateKey);

  std::vector<std::uint8_t> notAPoint(kPublicKeySize, 0xFF);
  EXPECT_CALL(
      *mock,
      logComputeSharedSecretFailure(AllOf(
          SelfKeyPrefixIs(keyPrefix),
          Field(&EcdhFailureArgs::algo, std::string(kAlgo)),
          Field(
              &EcdhFailureArgs::exceptionType,
              &typeid(CryptoInvalidInputException)))))
      .Times(1);

  EXPECT_THROW(
      crypto->computeSharedSecret(notAPoint, keyPrefix),
      CryptoInvalidInputException);
}

} // namespace
} // namespace cryptz
