// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/derivation/DerivationCrypto.h"

#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <openssl/rand.h>
#include <cstdint>
#include <memory>
#include <string>
#include <variant>
#include <vector>

#include "xsec_crypto/cryptz/cpp/aead/AeadConstants.h"
#include "xsec_crypto/cryptz/cpp/algos/aead/AeadAlgo.h"
#include "xsec_crypto/cryptz/cpp/algos/kdf/KdfAlgo.h"
#include "xsec_crypto/cryptz/cpp/algos/kdf/KdfImpl.h"
#include "xsec_crypto/cryptz/cpp/algos/mac/MacAlgo.h"
#include "xsec_crypto/cryptz/cpp/common/CryptoException.h"
#include "xsec_crypto/cryptz/cpp/derivation/DerivationConstants.h"
#include "xsec_crypto/cryptz/cpp/derivation/DerivationKeyStates.h"
#include "xsec_crypto/cryptz/cpp/logging/MockAeadCryptoLogger.h"
#include "xsec_crypto/cryptz/cpp/logging/MockDerivationCryptoLogger.h"
#include "xsec_crypto/cryptz/cpp/logging/MockMacCryptoLogger.h"
#include "xsec_crypto/cryptz/cpp/mac/MacConstants.h"

namespace cryptz {
namespace {

using ::testing::_;
using ::testing::ByMove;
using ::testing::Field;
using ::testing::NiceMock;
using ::testing::Return;
using ::testing::StrictMock;
using DstAlgo = std::variant<algos::aead::AeadAlgo, algos::mac::MacAlgo>;

std::unique_ptr<DerivationCrypto> makeDerivationCryptoWithLogger(
    const std::vector<std::uint8_t>& header,
    DstAlgo dstAlgo,
    std::unique_ptr<IDerivationCryptoLogger> logger) {
  std::vector<IDerivationKeyStates::Key> keys;
  std::vector<std::uint8_t> rawKey(32);
  if (RAND_bytes(rawKey.data(), static_cast<int>(rawKey.size())) != 1) {
    throw std::runtime_error("failed to generate random key");
  }
  auto kdf = algos::kdf::makeHkdfSha256(rawKey, dstAlgo);
  if (!kdf) {
    throw std::runtime_error("failed to create KDF");
  }
  std::string algo = std::holds_alternative<algos::aead::AeadAlgo>(dstAlgo)
      ? std::string(kHkdfSha256Aes256Gcm)
      : std::string(kHkdfSha256HmacSha256);
  keys.push_back(
      IDerivationKeyStates::Key{
          .header = header,
          .kdf = std::move(kdf),
          .algo = std::move(algo),
      });
  auto keyStates = std::make_unique<DerivationKeyStates>(std::move(keys), 0);
  return std::make_unique<DerivationCrypto>(
      std::move(keyStates), std::move(logger));
}

TEST(DerivationCryptoLoggingTest, deriveAeadCryptoCallsLogDeriveSuccess) {
  auto mockLogger = std::make_unique<MockDerivationCryptoLogger>();
  auto* mockLoggerPtr = mockLogger.get();

  EXPECT_CALL(*mockLoggerPtr, logDeriveAeadSuccess(_))
      .WillOnce([](const IDerivationCryptoLogger::LogDeriveSuccessArgs& args) {
        EXPECT_EQ(args.infoSize, 3u);
        // Single AES-256-GCM-deriving key, so the output size is that one key's
        // derived AEAD key length.
        EXPECT_EQ(
            args.totalKeyOutputSize,
            algos::aead::getKeyLength(algos::aead::AeadAlgo::AES_256_GCM));
        EXPECT_GE(args.aggregatedTimeUsec, 0);
      });

  auto derivationCrypto = makeDerivationCryptoWithLogger(
      {0x01} /* header */,
      algos::aead::AeadAlgo::AES_256_GCM,
      std::move(mockLogger));
  std::vector<std::uint8_t> info = {0x01, 0x02, 0x03};
  auto result = derivationCrypto->deriveAeadCrypto(info);
  ASSERT_NE(result, nullptr);
}

TEST(DerivationCryptoLoggingTest, deriveMacCryptoCallsLogDeriveSuccess) {
  auto mockLogger = std::make_unique<MockDerivationCryptoLogger>();
  auto* mockLoggerPtr = mockLogger.get();

  EXPECT_CALL(*mockLoggerPtr, logDeriveMacSuccess(_))
      .WillOnce([](const IDerivationCryptoLogger::LogDeriveSuccessArgs& args) {
        EXPECT_EQ(args.infoSize, 3u);
        // Single HMAC-SHA256-deriving key, so the output size is that one key's
        // derived MAC key length.
        EXPECT_EQ(
            args.totalKeyOutputSize,
            algos::mac::getKeyLength(algos::mac::MacAlgo::HMAC_SHA256));
        EXPECT_GE(args.aggregatedTimeUsec, 0);
      });

  auto derivationCrypto = makeDerivationCryptoWithLogger(
      {0x01} /* header */,
      algos::mac::MacAlgo::HMAC_SHA256,
      std::move(mockLogger));
  std::vector<std::uint8_t> info = {0x01, 0x02, 0x03};
  auto result = derivationCrypto->deriveMacCrypto(info);
  ASSERT_NE(result, nullptr);
}

TEST(DerivationCryptoLoggingTest, deriveDerivationCryptoCallsLogDeriveSuccess) {
  auto mockLogger = std::make_unique<MockDerivationCryptoLogger>();
  auto* mockLoggerPtr = mockLogger.get();

  EXPECT_CALL(*mockLoggerPtr, logDeriveDerivationSuccess(_))
      .WillOnce([](const IDerivationCryptoLogger::LogDeriveSuccessArgs& args) {
        EXPECT_EQ(args.infoSize, 3u);
        // Single HKDF-SHA256-based derivation key, so the output size is that
        // one key's derived KDF key length.
        EXPECT_EQ(
            args.totalKeyOutputSize,
            algos::kdf::getKeyLength(algos::kdf::KdfAlgo::HKDF_SHA256));
        EXPECT_GE(args.aggregatedTimeUsec, 0);
      });

  auto derivationCrypto = makeDerivationCryptoWithLogger(
      {0x01} /* header */,
      algos::aead::AeadAlgo::AES_256_GCM,
      std::move(mockLogger));
  std::vector<std::uint8_t> info = {0x01, 0x02, 0x03};
  auto result = derivationCrypto->deriveDerivationCrypto(info);
  ASSERT_NE(result, nullptr);
}

TEST(
    DerivationCryptoLoggingTest,
    deriveAeadCryptoCallsLogDeriveFailureOnError) {
  auto mockLogger = std::make_unique<MockDerivationCryptoLogger>();
  auto* mockLoggerPtr = mockLogger.get();

  EXPECT_CALL(*mockLoggerPtr, logDeriveAeadFailure(_))
      .WillOnce([](const IDerivationCryptoLogger::LogDeriveFailureArgs& args) {
        ASSERT_NE(args.exceptionTypePtr, nullptr);
        EXPECT_EQ(*args.exceptionTypePtr, typeid(CryptoInvalidInputException));
        EXPECT_EQ(args.infoSize, 0u);
        EXPECT_GE(args.aggregatedTimeUsec, 0);
      });

  auto derivationCrypto = makeDerivationCryptoWithLogger(
      {0x01} /* header */,
      algos::aead::AeadAlgo::AES_256_GCM,
      std::move(mockLogger));
  std::vector<std::uint8_t> emptyInfo;
  EXPECT_THROW(
      derivationCrypto->deriveAeadCrypto(emptyInfo),
      CryptoInvalidInputException);
}

// When a derived AeadCrypto performs an operation, it should report the AEAD
// algorithm it was derived for (matching a directly-constructed AeadCrypto),
// not the parent's derivation algorithm.
TEST(DerivationCryptoLoggingTest, derivedAeadLogsAeadAlgoOnEncrypt) {
  auto aeadLogger = std::make_unique<StrictMock<MockAeadCryptoLogger>>();
  auto* aeadLoggerPtr = aeadLogger.get();
  EXPECT_CALL(
      *aeadLoggerPtr,
      logEncryptSuccess(
          Field(&EncryptSuccessArgs::algo, std::string(kAes256Gcm))))
      .Times(1);

  // The derived AeadCrypto receives its logger from the derivation logger.
  auto derivationLogger =
      std::make_unique<NiceMock<MockDerivationCryptoLogger>>();
  EXPECT_CALL(*derivationLogger, createAeadCryptoLogger())
      .WillOnce(Return(
          ByMove(std::unique_ptr<IAeadCryptoLogger>(std::move(aeadLogger)))));

  auto derivationCrypto = makeDerivationCryptoWithLogger(
      {0x01} /* header */,
      algos::aead::AeadAlgo::AES_256_GCM,
      std::move(derivationLogger));

  std::vector<std::uint8_t> info = {0x01, 0x02, 0x03};
  auto aead = derivationCrypto->deriveAeadCrypto(info);
  ASSERT_NE(aead, nullptr);

  std::vector<std::uint8_t> plaintext = {0x48, 0x65, 0x6c, 0x6c, 0x6f};
  std::vector<std::uint8_t> aad;
  aead->encrypt(plaintext, aad);
}

// When a derived MacCrypto performs an operation, it should report the MAC
// algorithm it was derived for.
TEST(DerivationCryptoLoggingTest, derivedMacLogsMacAlgoOnMac) {
  auto macLogger = std::make_unique<StrictMock<MockMacCryptoLogger>>();
  auto* macLoggerPtr = macLogger.get();
  EXPECT_CALL(
      *macLoggerPtr,
      logMacSuccess(Field(&MacSuccessArgs::algo, std::string(kHmacSha256))))
      .Times(1);

  auto derivationLogger =
      std::make_unique<NiceMock<MockDerivationCryptoLogger>>();
  EXPECT_CALL(*derivationLogger, createMacCryptoLogger())
      .WillOnce(Return(
          ByMove(std::unique_ptr<IMacCryptoLogger>(std::move(macLogger)))));

  auto derivationCrypto = makeDerivationCryptoWithLogger(
      {0x01} /* header */,
      algos::mac::MacAlgo::HMAC_SHA256,
      std::move(derivationLogger));

  std::vector<std::uint8_t> info = {0x01, 0x02, 0x03};
  auto mac = derivationCrypto->deriveMacCrypto(info);
  ASSERT_NE(mac, nullptr);

  std::vector<std::uint8_t> message = {0x48, 0x65, 0x6c, 0x6c, 0x6f};
  mac->mac(message);
}

// A derived DerivationCrypto keeps the parent's derivation algorithm, so an
// AeadCrypto derived from it still reports the correct AEAD algorithm. The
// loggers are chained: parent -> child derivation logger -> aead logger.
TEST(
    DerivationCryptoLoggingTest,
    derivedDerivationPropagatesAlgoToDerivedAead) {
  auto aeadLogger = std::make_unique<StrictMock<MockAeadCryptoLogger>>();
  auto* aeadLoggerPtr = aeadLogger.get();
  EXPECT_CALL(
      *aeadLoggerPtr,
      logEncryptSuccess(
          Field(&EncryptSuccessArgs::algo, std::string(kAes256Gcm))))
      .Times(1);

  // The child DerivationCrypto's logger (created by the parent) hands out the
  // aead logger above when an AeadCrypto is derived from the child.
  auto childLogger = std::make_unique<NiceMock<MockDerivationCryptoLogger>>();
  EXPECT_CALL(*childLogger, createAeadCryptoLogger())
      .WillOnce(Return(
          ByMove(std::unique_ptr<IAeadCryptoLogger>(std::move(aeadLogger)))));

  auto parentLogger = std::make_unique<NiceMock<MockDerivationCryptoLogger>>();
  EXPECT_CALL(*parentLogger, createDerivationCryptoLogger())
      .WillOnce(Return(ByMove(
          std::unique_ptr<IDerivationCryptoLogger>(std::move(childLogger)))));

  auto parent = makeDerivationCryptoWithLogger(
      {0x01} /* header */,
      algos::aead::AeadAlgo::AES_256_GCM,
      std::move(parentLogger));

  std::vector<std::uint8_t> info = {0x01, 0x02, 0x03};
  auto childDerivation = parent->deriveDerivationCrypto(info);
  ASSERT_NE(childDerivation, nullptr);

  auto aead = childDerivation->deriveAeadCrypto(info);
  ASSERT_NE(aead, nullptr);

  std::vector<std::uint8_t> plaintext = {0x48, 0x65, 0x6c, 0x6c, 0x6f};
  std::vector<std::uint8_t> aad;
  aead->encrypt(plaintext, aad);
}

} // namespace
} // namespace cryptz
