// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/hpke/HpkeSealCrypto.h"

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "xsec_crypto/cryptz/cpp/algos/hpke/HpkeSeal.h"
#include "xsec_crypto/cryptz/cpp/algos/hpke/hpke-x25519-sha256-aes128gcm/HpkeSealX25519Sha256Aes128Gcm.h"
#include "xsec_crypto/cryptz/cpp/common/CryptoException.h"
#include "xsec_crypto/cryptz/cpp/hpke/HpkeSealKeyStates.h"
#include "xsec_crypto/cryptz/cpp/logging/IHpkeSealCryptoLogger.h"
#include "xsec_crypto/cryptz/cpp/logging/MockHpkeSealCryptoLogger.h"
#include "xsec_crypto/cryptz/cpp/utils/X25519TestHelpers.h"

using namespace ::testing;

namespace cryptz {
namespace {

using util::generateX25519Keypair;

// X25519-SHA256-AES128GCM constants used to compute expected ciphertext sizes.
constexpr std::size_t kEncLen = 32;
constexpr std::size_t kTagLen = 16;

struct SealCryptoWithMock {
  std::unique_ptr<HpkeSealCrypto> crypto;
  MockHpkeSealCryptoLogger* mock;
};

SealCryptoWithMock makeSealCryptoWithLogger(
    std::vector<std::uint8_t> header,
    std::span<const std::uint8_t> pk) {
  auto seal = algos::hpke::x25519sha256aes128gcm::makeSeal(pk);
  std::vector<IHpkeSealKeyStates::Key> keys;
  keys.emplace_back(std::move(header), std::move(seal));
  auto keyStates = std::make_unique<HpkeSealKeyStates>(
      std::move(keys), 0 /* primaryIndex */);

  auto logger = std::make_unique<StrictMock<MockHpkeSealCryptoLogger>>();
  auto* mockPtr = logger.get();
  auto crypto =
      std::make_unique<HpkeSealCrypto>(std::move(keyStates), std::move(logger));
  return {std::move(crypto), mockPtr};
}

TEST(HpkeSealCryptoLoggingTest, sealCallsLogSealSuccess) {
  auto kp = generateX25519Keypair();
  std::vector<std::uint8_t> header{0x01, 0x02};
  auto [crypto, mock] = makeSealCryptoWithLogger(header, kp.pk);

  std::vector<std::uint8_t> plaintext{'H', 'e', 'l', 'l', 'o'};
  std::vector<std::uint8_t> info{0x10};
  std::vector<std::uint8_t> aad{0xAA};

  EXPECT_CALL(
      *mock,
      logSealSuccess(AllOf(
          ResultOf(
              [&header](const SealSuccessArgs& a) {
                return std::equal(
                    a.header.begin(),
                    a.header.end(),
                    header.begin(),
                    header.end());
              },
              true),
          Field(&SealSuccessArgs::plaintextSize, plaintext.size()),
          Field(
              &SealSuccessArgs::ciphertextSize,
              header.size() + kEncLen + plaintext.size() + kTagLen),
          Field(&SealSuccessArgs::durationUsec, Ge(0)))))
      .Times(1);

  crypto->seal(plaintext, info, aad);
}

TEST(HpkeSealCryptoLoggingTest, sealStringCallsLogSealSuccess) {
  auto kp = generateX25519Keypair();
  std::vector<std::uint8_t> header{0x01};
  auto [crypto, mock] = makeSealCryptoWithLogger(header, kp.pk);

  std::string_view plaintextStr = "hello";

  EXPECT_CALL(
      *mock,
      logSealSuccess(AllOf(
          ResultOf(
              [&header](const SealSuccessArgs& a) {
                return std::equal(
                    a.header.begin(),
                    a.header.end(),
                    header.begin(),
                    header.end());
              },
              true),
          Field(&SealSuccessArgs::plaintextSize, plaintextStr.size()),
          Field(
              &SealSuccessArgs::ciphertextSize,
              header.size() + kEncLen + plaintextStr.size() + kTagLen),
          Field(&SealSuccessArgs::durationUsec, Ge(0)))))
      .Times(1);

  crypto->seal(plaintextStr, "info", "aad");
}

// Stub HpkeSeal that always fails, used to trigger seal failure.
class FailingHpkeSeal : public algos::hpke::HpkeSeal {
 public:
  [[nodiscard]] bool singleShotSealBase(
      std::span<const std::uint8_t> /*info*/,
      std::span<const std::uint8_t> /*aad*/,
      std::span<const std::uint8_t> /*plaintext*/,
      std::span<std::uint8_t> /*encapsulated*/,
      std::span<std::uint8_t> /*ciphertext*/) const noexcept override {
    return false;
  }

  [[nodiscard]] std::size_t encapsulatedKeySize() const noexcept override {
    return 32;
  }
  [[nodiscard]] std::size_t tagSize() const noexcept override {
    return 16;
  }
};

TEST(HpkeSealCryptoLoggingTest, sealFailureCallsLogSealFailure) {
  std::vector<std::uint8_t> header{0x01};

  std::vector<IHpkeSealKeyStates::Key> keys;
  keys.emplace_back(header, std::make_unique<FailingHpkeSeal>());
  auto keyStates = std::make_unique<HpkeSealKeyStates>(
      std::move(keys), 0 /* primaryIndex */);

  auto logger = std::make_unique<StrictMock<MockHpkeSealCryptoLogger>>();
  auto* mock = logger.get();
  HpkeSealCrypto crypto(std::move(keyStates), std::move(logger));

  std::vector<std::uint8_t> plaintext{'H', 'e', 'l', 'l', 'o'};
  std::vector<std::uint8_t> info;
  std::vector<std::uint8_t> aad;

  EXPECT_CALL(
      *mock,
      logSealFailure(AllOf(
          ResultOf(
              [&header](const SealFailureArgs& a) {
                return std::equal(
                    a.header.begin(),
                    a.header.end(),
                    header.begin(),
                    header.end());
              },
              true),
          Field(&SealFailureArgs::plaintextSize, plaintext.size()),
          Field(&SealFailureArgs::exceptionType, &typeid(CryptoException)),
          Field(&SealFailureArgs::durationUsec, Ge(0)))))
      .Times(1);

  EXPECT_THROW(crypto.seal(plaintext, info, aad), CryptoException);
}

TEST(HpkeSealCryptoLoggingTest, sealStringFailureCallsLogSealFailure) {
  std::vector<std::uint8_t> header{0x01};

  std::vector<IHpkeSealKeyStates::Key> keys;
  keys.emplace_back(header, std::make_unique<FailingHpkeSeal>());
  auto keyStates = std::make_unique<HpkeSealKeyStates>(
      std::move(keys), 0 /* primaryIndex */);

  auto logger = std::make_unique<StrictMock<MockHpkeSealCryptoLogger>>();
  auto* mock = logger.get();
  HpkeSealCrypto crypto(std::move(keyStates), std::move(logger));

  std::string_view plaintextStr = "hello";

  EXPECT_CALL(
      *mock,
      logSealFailure(AllOf(
          ResultOf(
              [&header](const SealFailureArgs& a) {
                return std::equal(
                    a.header.begin(),
                    a.header.end(),
                    header.begin(),
                    header.end());
              },
              true),
          Field(&SealFailureArgs::plaintextSize, plaintextStr.size()),
          Field(&SealFailureArgs::exceptionType, &typeid(CryptoException)),
          Field(&SealFailureArgs::durationUsec, Ge(0)))))
      .Times(1);

  EXPECT_THROW(crypto.seal(plaintextStr, "info", "aad"), CryptoException);
}

} // namespace
} // namespace cryptz
