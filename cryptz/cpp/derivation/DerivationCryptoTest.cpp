// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/derivation/DerivationCrypto.h"

#include <gtest/gtest.h>
#include <openssl/rand.h>
#include <cstdint>
#include <memory>
#include <string>
#include <variant>
#include <vector>

#include <gmock/gmock.h>

#include "xsec_crypto/cryptz/cpp/algos/aead/AeadAlgo.h"
#include "xsec_crypto/cryptz/cpp/algos/kdf/KdfImpl.h"
#include "xsec_crypto/cryptz/cpp/algos/mac/MacAlgo.h"
#include "xsec_crypto/cryptz/cpp/common/CryptoException.h"
#include "xsec_crypto/cryptz/cpp/derivation/DerivationConstants.h"
#include "xsec_crypto/cryptz/cpp/derivation/DerivationKeyStates.h"
#include "xsec_crypto/cryptz/cpp/derivation/IDerivationKeyStates.h"
#include "xsec_crypto/cryptz/cpp/logging/IDerivationCryptoLogger.h"
#include "xsec_crypto/cryptz/cpp/logging/MockDerivationCryptoLogger.h"

namespace cryptz {
namespace {

using namespace ::testing;
using DstAlgo = std::variant<algos::aead::AeadAlgo, algos::mac::MacAlgo>;

std::vector<std::uint8_t> randomKey() {
  std::vector<std::uint8_t> key(32);
  if (RAND_bytes(key.data(), static_cast<int>(key.size())) != 1) {
    throw std::runtime_error("failed to generate random key");
  }
  return key;
}

std::unique_ptr<DerivationCrypto> makeDerivationCrypto(
    const std::vector<std::vector<std::uint8_t>>& headers,
    std::uint32_t currentKeyIndex,
    DstAlgo dstAlgo) {
  std::string algo = std::holds_alternative<algos::aead::AeadAlgo>(dstAlgo)
      ? std::string(kHkdfSha256Aes256Gcm)
      : std::string(kHkdfSha256HmacSha256);
  std::vector<IDerivationKeyStates::Key> keys;
  for (const auto& header : headers) {
    auto kdf = algos::kdf::makeHkdfSha256(randomKey(), dstAlgo);
    if (!kdf) {
      throw std::runtime_error("failed to create KDF");
    }
    keys.push_back(
        IDerivationKeyStates::Key{
            .header = header,
            .kdf = std::move(kdf),
            .algo = algo,
        });
  }
  auto keyStates =
      std::make_unique<DerivationKeyStates>(std::move(keys), currentKeyIndex);
  return std::make_unique<DerivationCrypto>(std::move(keyStates));
}

std::unique_ptr<DerivationCrypto> makeDerivationCrypto(
    const std::vector<std::uint8_t>& header,
    DstAlgo dstAlgo) {
  return makeDerivationCrypto({header}, 0, dstAlgo);
}

TEST(DerivationCryptoTest, deriveAeadCryptoSucceeds) {
  auto derivationCrypto =
      makeDerivationCrypto({0x01}, algos::aead::AeadAlgo::AES_256_GCM);
  std::vector<std::uint8_t> info = {0x01, 0x02, 0x03};
  auto aeadCrypto = derivationCrypto->deriveAeadCrypto(info);
  ASSERT_NE(aeadCrypto, nullptr);
}

TEST(DerivationCryptoTest, deriveAeadCryptoWithEmptyInfoFails) {
  auto derivationCrypto =
      makeDerivationCrypto({0x01}, algos::aead::AeadAlgo::AES_256_GCM);
  std::vector<std::uint8_t> emptyInfo;
  EXPECT_THROW(derivationCrypto->deriveAeadCrypto(emptyInfo), CryptoException);
}

TEST(DerivationCryptoTest, deriveMacCryptoSucceeds) {
  auto derivationCrypto =
      makeDerivationCrypto({0x01}, algos::mac::MacAlgo::HMAC_SHA256);
  std::vector<std::uint8_t> info = {0x01, 0x02, 0x03};
  auto macCrypto = derivationCrypto->deriveMacCrypto(info);
  ASSERT_NE(macCrypto, nullptr);
}

TEST(DerivationCryptoTest, deriveMacCryptoWithEmptyInfoFails) {
  auto derivationCrypto =
      makeDerivationCrypto({0x01}, algos::mac::MacAlgo::HMAC_SHA256);
  std::vector<std::uint8_t> emptyInfo;
  EXPECT_THROW(derivationCrypto->deriveMacCrypto(emptyInfo), CryptoException);
}

TEST(DerivationCryptoTest, deriveDerivationCryptoSucceeds) {
  auto derivationCrypto =
      makeDerivationCrypto({0x01}, algos::aead::AeadAlgo::AES_256_GCM);
  std::vector<std::uint8_t> info = {0x01, 0x02, 0x03};
  auto derivedDerivationCrypto = derivationCrypto->deriveDerivationCrypto(info);
  ASSERT_NE(derivedDerivationCrypto, nullptr);
}

TEST(DerivationCryptoTest, deriveDerivationCryptoWithEmptyInfoFails) {
  auto derivationCrypto =
      makeDerivationCrypto({0x01}, algos::aead::AeadAlgo::AES_256_GCM);
  std::vector<std::uint8_t> emptyInfo;
  EXPECT_THROW(
      derivationCrypto->deriveDerivationCrypto(emptyInfo), CryptoException);
}

TEST(DerivationCryptoTest, derivedAeadCryptoCanEncryptDecryptRoundtrip) {
  auto derivationCrypto =
      makeDerivationCrypto({0x01}, algos::aead::AeadAlgo::AES_256_GCM);
  std::vector<std::uint8_t> info = {0x01, 0x02, 0x03};
  auto aeadCrypto = derivationCrypto->deriveAeadCrypto(info);

  std::vector<std::uint8_t> plaintext = {0x48, 0x65, 0x6c, 0x6c, 0x6f};
  std::vector<std::uint8_t> aad = {0x61, 0x61, 0x64};

  auto ciphertext = aeadCrypto->encrypt(plaintext, aad);
  auto decrypted = aeadCrypto->decrypt(ciphertext, aad);

  EXPECT_EQ(plaintext, decrypted);
}

TEST(DerivationCryptoTest, derivedMacCryptoCanMacAndVerifyRoundtrip) {
  auto derivationCrypto =
      makeDerivationCrypto({0x01}, algos::mac::MacAlgo::HMAC_SHA256);
  std::vector<std::uint8_t> info = {0x01, 0x02, 0x03};
  auto macCrypto = derivationCrypto->deriveMacCrypto(info);

  std::vector<std::uint8_t> message = {0x48, 0x65, 0x6c, 0x6c, 0x6f};

  auto tag = macCrypto->mac(message);
  bool valid = macCrypto->isValidMac(message, tag);

  EXPECT_TRUE(valid);
}

TEST(DerivationCryptoTest, PerCallDeriveAeadWithLogger) {
  auto crypto =
      makeDerivationCrypto({0x01}, algos::aead::AeadAlgo::AES_256_GCM);

  StrictMock<MockDerivationCryptoLogger> logger;
  EXPECT_CALL(logger, logDeriveAeadSuccess(_)).Times(1);
  EXPECT_CALL(logger, createAeadCryptoLogger()).Times(1);

  std::vector<std::uint8_t> info = {0x01, 0x02, 0x03};
  auto aeadCrypto = crypto->deriveAeadCrypto(info, &logger);
  ASSERT_NE(aeadCrypto, nullptr);
}

TEST(DerivationCryptoTest, PerCallDeriveMacWithLogger) {
  auto crypto = makeDerivationCrypto({0x01}, algos::mac::MacAlgo::HMAC_SHA256);

  StrictMock<MockDerivationCryptoLogger> logger;
  EXPECT_CALL(logger, logDeriveMacSuccess(_)).Times(1);
  EXPECT_CALL(logger, createMacCryptoLogger()).Times(1);

  std::vector<std::uint8_t> info = {0x01, 0x02, 0x03};
  auto macCrypto = crypto->deriveMacCrypto(info, &logger);
  ASSERT_NE(macCrypto, nullptr);
}

TEST(DerivationCryptoTest, PerCallDeriveDerivationWithLogger) {
  auto crypto =
      makeDerivationCrypto({0x01}, algos::aead::AeadAlgo::AES_256_GCM);

  StrictMock<MockDerivationCryptoLogger> logger;
  EXPECT_CALL(logger, logDeriveDerivationSuccess(_)).Times(1);
  EXPECT_CALL(logger, createDerivationCryptoLogger()).Times(1);

  std::vector<std::uint8_t> info = {0x01, 0x02, 0x03};
  auto derivedCrypto = crypto->deriveDerivationCrypto(info, &logger);
  ASSERT_NE(derivedCrypto, nullptr);
}

TEST(DerivationCryptoTest, PerCallDeriveWithNullLoggerFallsBackToDefault) {
  auto crypto =
      makeDerivationCrypto({0x01}, algos::aead::AeadAlgo::AES_256_GCM);

  std::vector<std::uint8_t> info = {0x01, 0x02, 0x03};
  auto aeadCrypto = crypto->deriveAeadCrypto(info, nullptr);
  ASSERT_NE(aeadCrypto, nullptr);
}

TEST(DerivationCryptoTest, PerCallDeriveAeadFailureCallsLogger) {
  auto crypto =
      makeDerivationCrypto({0x01}, algos::aead::AeadAlgo::AES_256_GCM);

  StrictMock<MockDerivationCryptoLogger> logger;
  EXPECT_CALL(
      logger,
      logDeriveAeadFailure(Field(
          &IDerivationCryptoLogger::LogDeriveFailureArgs::exceptionTypePtr,
          &typeid(CryptoInvalidInputException))))
      .Times(1);

  std::vector<std::uint8_t> emptyInfo;
  EXPECT_THROW(
      crypto->deriveAeadCrypto(emptyInfo, &logger),
      CryptoInvalidInputException);
}

TEST(DerivationCryptoTest, OneArgOverloadUsesMemberLoggerAead) {
  auto kdf = algos::kdf::makeHkdfSha256(
      randomKey(), algos::aead::AeadAlgo::AES_256_GCM);
  std::vector<IDerivationKeyStates::Key> keys;
  keys.push_back(
      IDerivationKeyStates::Key{
          .header = std::vector<std::uint8_t>{0x01},
          .kdf = std::move(kdf),
          .algo = std::string(kHkdfSha256Aes256Gcm),
      });
  auto keyStates = std::make_unique<DerivationKeyStates>(std::move(keys), 0);

  auto memberLogger =
      std::make_unique<StrictMock<MockDerivationCryptoLogger>>();
  auto* memberMock = memberLogger.get();
  DerivationCrypto crypto(std::move(keyStates), std::move(memberLogger));

  EXPECT_CALL(*memberMock, logDeriveAeadSuccess(_)).Times(1);
  EXPECT_CALL(*memberMock, createAeadCryptoLogger()).Times(1);

  std::vector<std::uint8_t> info = {0x01, 0x02, 0x03};
  auto aeadCrypto = crypto.deriveAeadCrypto(info);
  EXPECT_NE(aeadCrypto, nullptr);
}

TEST(DerivationCryptoTest, OneArgOverloadUsesMemberLoggerMac) {
  auto kdf =
      algos::kdf::makeHkdfSha256(randomKey(), algos::mac::MacAlgo::HMAC_SHA256);
  std::vector<IDerivationKeyStates::Key> keys;
  keys.push_back(
      IDerivationKeyStates::Key{
          .header = std::vector<std::uint8_t>{0x01},
          .kdf = std::move(kdf),
          .algo = std::string(kHkdfSha256HmacSha256),
      });
  auto keyStates = std::make_unique<DerivationKeyStates>(std::move(keys), 0);

  auto memberLogger =
      std::make_unique<StrictMock<MockDerivationCryptoLogger>>();
  auto* memberMock = memberLogger.get();
  DerivationCrypto crypto(std::move(keyStates), std::move(memberLogger));

  EXPECT_CALL(*memberMock, logDeriveMacSuccess(_)).Times(1);
  EXPECT_CALL(*memberMock, createMacCryptoLogger()).Times(1);

  std::vector<std::uint8_t> info = {0x01, 0x02, 0x03};
  auto macCrypto = crypto.deriveMacCrypto(info);
  EXPECT_NE(macCrypto, nullptr);
}

TEST(DerivationCryptoTest, OneArgOverloadUsesMemberLoggerDerivation) {
  auto kdf = algos::kdf::makeHkdfSha256(
      randomKey(), algos::aead::AeadAlgo::AES_256_GCM);
  std::vector<IDerivationKeyStates::Key> keys;
  keys.push_back(
      IDerivationKeyStates::Key{
          .header = std::vector<std::uint8_t>{0x01},
          .kdf = std::move(kdf),
          .algo = std::string(kHkdfSha256Aes256Gcm),
      });
  auto keyStates = std::make_unique<DerivationKeyStates>(std::move(keys), 0);

  auto memberLogger =
      std::make_unique<StrictMock<MockDerivationCryptoLogger>>();
  auto* memberMock = memberLogger.get();
  DerivationCrypto crypto(std::move(keyStates), std::move(memberLogger));

  EXPECT_CALL(*memberMock, logDeriveDerivationSuccess(_)).Times(1);
  EXPECT_CALL(*memberMock, createDerivationCryptoLogger()).Times(1);

  std::vector<std::uint8_t> info = {0x01, 0x02, 0x03};
  auto derivedCrypto = crypto.deriveDerivationCrypto(info);
  EXPECT_NE(derivedCrypto, nullptr);
}

} // namespace
} // namespace cryptz
