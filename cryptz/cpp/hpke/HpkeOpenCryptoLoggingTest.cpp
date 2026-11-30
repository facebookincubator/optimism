// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/hpke/HpkeOpenCrypto.h"

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "xsec_crypto/cryptz/cpp/algos/hpke/hpke-x25519-sha256-aes128gcm/HpkeOpenX25519Sha256Aes128Gcm.h"
#include "xsec_crypto/cryptz/cpp/algos/hpke/hpke-x25519-sha256-aes128gcm/HpkeSealX25519Sha256Aes128Gcm.h"
#include "xsec_crypto/cryptz/cpp/common/CryptoException.h"
#include "xsec_crypto/cryptz/cpp/hpke/HpkeOpenKeyStates.h"
#include "xsec_crypto/cryptz/cpp/hpke/HpkeSealCrypto.h"
#include "xsec_crypto/cryptz/cpp/hpke/HpkeSealKeyStates.h"
#include "xsec_crypto/cryptz/cpp/logging/IHpkeOpenCryptoLogger.h"
#include "xsec_crypto/cryptz/cpp/logging/MockHpkeOpenCryptoLogger.h"
#include "xsec_crypto/cryptz/cpp/utils/X25519TestHelpers.h"

using namespace ::testing;

namespace cryptz {
namespace {

using util::generateX25519Keypair;

// X25519-SHA256-AES128GCM constants used to compute expected ciphertext sizes.
constexpr std::size_t kEncLen = 32;
constexpr std::size_t kTagLen = 16;

struct OpenCryptoWithMock {
  std::unique_ptr<HpkeOpenCrypto> crypto;
  MockHpkeOpenCryptoLogger* mock;
};

OpenCryptoWithMock makeOpenCryptoWithLogger(
    std::vector<std::uint8_t> header,
    std::span<const std::uint8_t> sk) {
  auto open = algos::hpke::x25519sha256aes128gcm::makeOpen(sk);
  std::vector<IHpkeOpenKeyStates::Key> keys;
  keys.emplace_back(std::move(header), std::move(open));
  auto keyStates = std::make_unique<HpkeOpenKeyStates>(std::move(keys));

  auto logger = std::make_unique<StrictMock<MockHpkeOpenCryptoLogger>>();
  auto* mockPtr = logger.get();
  auto crypto =
      std::make_unique<HpkeOpenCrypto>(std::move(keyStates), std::move(logger));
  return {std::move(crypto), mockPtr};
}

std::unique_ptr<HpkeSealCrypto> makeSealCrypto(
    std::vector<std::uint8_t> header,
    std::span<const std::uint8_t> pk) {
  auto seal = algos::hpke::x25519sha256aes128gcm::makeSeal(pk);
  std::vector<IHpkeSealKeyStates::Key> keys;
  keys.emplace_back(std::move(header), std::move(seal));
  auto keyStates = std::make_unique<HpkeSealKeyStates>(
      std::move(keys), 0 /* primaryIndex */);
  return std::make_unique<HpkeSealCrypto>(std::move(keyStates));
}

TEST(HpkeOpenCryptoLoggingTest, openCallsLogOpenSuccess) {
  auto kp = generateX25519Keypair();
  std::vector<std::uint8_t> header{0x01};

  auto sealer = makeSealCrypto(header, kp.pk);
  auto [opener, mock] = makeOpenCryptoWithLogger(header, kp.sk);

  std::vector<std::uint8_t> plaintext{'H', 'e', 'l', 'l', 'o'};
  std::vector<std::uint8_t> info{0x10};
  std::vector<std::uint8_t> aad{0xAA};

  auto ciphertext = sealer->seal(plaintext, info, aad);

  std::size_t expectedCiphertextSize =
      header.size() + kEncLen + plaintext.size() + kTagLen;
  EXPECT_CALL(
      *mock,
      logOpenSuccess(AllOf(
          ResultOf(
              [&header](const OpenSuccessArgs& a) {
                return std::equal(
                    a.header.begin(),
                    a.header.end(),
                    header.begin(),
                    header.end());
              },
              true),
          Field(&OpenSuccessArgs::ciphertextSize, expectedCiphertextSize),
          Field(&OpenSuccessArgs::plaintextSize, plaintext.size()),
          Field(&OpenSuccessArgs::durationUsec, Ge(0)))))
      .Times(1);

  opener->open(ciphertext, info, aad);
}

TEST(HpkeOpenCryptoLoggingTest, openStringCallsLogOpenSuccess) {
  auto kp = generateX25519Keypair();
  std::vector<std::uint8_t> header{0x01};

  auto sealer = makeSealCrypto(header, kp.pk);
  auto [opener, mock] = makeOpenCryptoWithLogger(header, kp.sk);

  std::string_view plaintextStr = "hello";
  auto ciphertext = sealer->seal(plaintextStr, "info", "aad");

  std::size_t expectedCiphertextSize =
      header.size() + kEncLen + plaintextStr.size() + kTagLen;
  EXPECT_CALL(
      *mock,
      logOpenSuccess(AllOf(
          ResultOf(
              [&header](const OpenSuccessArgs& a) {
                return std::equal(
                    a.header.begin(),
                    a.header.end(),
                    header.begin(),
                    header.end());
              },
              true),
          Field(&OpenSuccessArgs::ciphertextSize, expectedCiphertextSize),
          Field(&OpenSuccessArgs::plaintextSize, plaintextStr.size()),
          Field(&OpenSuccessArgs::durationUsec, Ge(0)))))
      .Times(1);

  opener->open(ciphertext, "info", "aad");
}

TEST(HpkeOpenCryptoLoggingTest, openFailureCallsLogOpenFailure) {
  auto kp = generateX25519Keypair();
  std::vector<std::uint8_t> header{0x01};

  auto [opener, mock] = makeOpenCryptoWithLogger(header, kp.sk);

  // Garbage ciphertext with correct header prefix, big enough to pass size
  // checks.
  std::vector<std::uint8_t> badCiphertext(
      header.size() + kEncLen + kTagLen + 1, 0x00);
  std::copy(header.begin(), header.end(), badCiphertext.begin());

  EXPECT_CALL(
      *mock,
      logOpenFailure(AllOf(
          ResultOf(
              [](const OpenFailureArgs& a) { return a.header.empty(); }, true),
          Field(&OpenFailureArgs::ciphertextSize, badCiphertext.size()),
          Field(&OpenFailureArgs::exceptionType, &typeid(CryptoException)),
          Field(&OpenFailureArgs::durationUsec, Ge(0)))))
      .Times(1);

  std::vector<std::uint8_t> info;
  std::vector<std::uint8_t> aad;
  EXPECT_THROW(opener->open(badCiphertext, info, aad), CryptoException);
}

TEST(HpkeOpenCryptoLoggingTest, openStringFailureCallsLogOpenFailure) {
  auto kp = generateX25519Keypair();
  std::vector<std::uint8_t> header{0x01};

  auto [opener, mock] = makeOpenCryptoWithLogger(header, kp.sk);

  // Garbage ciphertext string with correct header prefix.
  std::string badCiphertext(header.size() + kEncLen + kTagLen + 1, '\0');
  std::copy(header.begin(), header.end(), badCiphertext.begin());

  EXPECT_CALL(
      *mock,
      logOpenFailure(AllOf(
          ResultOf(
              [](const OpenFailureArgs& a) { return a.header.empty(); }, true),
          Field(&OpenFailureArgs::ciphertextSize, badCiphertext.size()),
          Field(&OpenFailureArgs::exceptionType, &typeid(CryptoException)),
          Field(&OpenFailureArgs::durationUsec, Ge(0)))))
      .Times(1);

  EXPECT_THROW(opener->open(badCiphertext, "info", "aad"), CryptoException);
}

TEST(HpkeOpenCryptoLoggingTest, openFailureWithMultipleMatchingHeaders) {
  auto kp1 = generateX25519Keypair();
  auto kp2 = generateX25519Keypair();
  std::vector<std::uint8_t> header{0x01};

  // Two keys with the same header
  std::vector<IHpkeOpenKeyStates::Key> keys;
  keys.emplace_back(
      header, algos::hpke::x25519sha256aes128gcm::makeOpen(kp1.sk));
  keys.emplace_back(
      header, algos::hpke::x25519sha256aes128gcm::makeOpen(kp2.sk));
  auto keyStates = std::make_unique<HpkeOpenKeyStates>(std::move(keys));

  auto logger = std::make_unique<StrictMock<MockHpkeOpenCryptoLogger>>();
  auto* mock = logger.get();
  HpkeOpenCrypto opener(std::move(keyStates), std::move(logger));

  // Garbage ciphertext with correct header prefix, big enough to pass size
  // checks. Both keys match this header, so the logged header should be empty.
  std::vector<std::uint8_t> badCiphertext(
      header.size() + kEncLen + kTagLen + 1, 0x00);
  std::copy(header.begin(), header.end(), badCiphertext.begin());

  EXPECT_CALL(
      *mock,
      logOpenFailure(AllOf(
          ResultOf(
              [](const OpenFailureArgs& a) { return a.header.empty(); }, true),
          Field(&OpenFailureArgs::ciphertextSize, badCiphertext.size()),
          Field(&OpenFailureArgs::exceptionType, &typeid(CryptoException)),
          Field(&OpenFailureArgs::durationUsec, Ge(0)))))
      .Times(1);

  std::vector<std::uint8_t> info;
  std::vector<std::uint8_t> aad;
  EXPECT_THROW(opener.open(badCiphertext, info, aad), CryptoException);
}

} // namespace
} // namespace cryptz
