// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/mac/MacCrypto.h"

#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <openssl/rand.h>

#include "xsec_crypto/cryptz/cpp/algos/mac/Mac.h"
#include "xsec_crypto/cryptz/cpp/algos/mac/hmac-sha256/HmacSha256.h"
#include "xsec_crypto/cryptz/cpp/common/CryptoException.h"
#include "xsec_crypto/cryptz/cpp/logging/IMacCryptoLogger.h"
#include "xsec_crypto/cryptz/cpp/logging/MockMacCryptoLogger.h"
#include "xsec_crypto/cryptz/cpp/mac/IMacKeyStates.h"
#include "xsec_crypto/cryptz/cpp/mac/MacKeyStates.h"

using namespace ::testing;

namespace cryptz {
namespace {

constexpr std::string_view kAlgo = "hmac-sha256";

std::vector<std::uint8_t> randomKey() {
  std::vector<std::uint8_t> key(32);
  RAND_bytes(key.data(), static_cast<int>(key.size()));
  return key;
}

struct CryptoWithMock {
  std::unique_ptr<MacCrypto> crypto;
  MockMacCryptoLogger* mock;
};

CryptoWithMock makeCryptoWithLogger(
    std::vector<std::uint8_t> header,
    std::vector<std::uint8_t> key) {
  std::vector<IMacKeyStates::Key> keys;
  keys.push_back(
      IMacKeyStates::Key{
          .header = std::move(header),
          .mac = algos::mac::hmac_sha256::make(key),
          .algo = std::string(kAlgo),
      });
  auto keyStates =
      std::make_unique<MacKeyStates>(std::move(keys), 0 /* currentKeyIndex */);

  auto logger = std::make_unique<StrictMock<MockMacCryptoLogger>>();
  auto* mockPtr = logger.get();
  auto crypto =
      std::make_unique<MacCrypto>(std::move(keyStates), std::move(logger));
  return {std::move(crypto), mockPtr};
}

constexpr std::size_t kTagSize = 32;

class FailingMac : public algos::mac::Mac {
 public:
  [[nodiscard]] bool mac(
      std::span<const std::uint8_t> /*message*/,
      std::span<std::uint8_t> /*tag*/) const noexcept override {
    return false;
  }

  [[nodiscard]] bool isValidMac(
      std::span<const std::uint8_t> /*message*/,
      std::span<const std::uint8_t> /*tag*/) const noexcept override {
    return false;
  }

  [[nodiscard]] std::size_t tagSize() const noexcept override {
    return 32;
  }
};

TEST(MacCryptoLoggingTest, macCallsLogMacSuccess) {
  std::vector<std::uint8_t> header{0x01, 0x02};
  auto [crypto, mock] = makeCryptoWithLogger(header, randomKey());

  EXPECT_CALL(
      *mock,
      logMacSuccess(AllOf(
          ResultOf(
              [&header](const MacSuccessArgs& a) {
                return std::equal(
                    a.header.begin(),
                    a.header.end(),
                    header.begin(),
                    header.end());
              },
              true),
          Field(&MacSuccessArgs::algo, std::string(kAlgo)),
          Field(&MacSuccessArgs::messageSize, 5u),
          Field(&MacSuccessArgs::macSize, header.size() + kTagSize),
          Field(&MacSuccessArgs::durationUsec, Ge(0)))))
      .Times(1);

  std::vector<std::uint8_t> message{'H', 'e', 'l', 'l', 'o'};
  crypto->mac(message);
}

TEST(MacCryptoLoggingTest, macStringCallsLogMacSuccess) {
  std::vector<std::uint8_t> header{0x01};
  auto [crypto, mock] = makeCryptoWithLogger(header, randomKey());

  EXPECT_CALL(
      *mock,
      logMacSuccess(AllOf(
          ResultOf(
              [&header](const MacSuccessArgs& a) {
                return std::equal(
                    a.header.begin(),
                    a.header.end(),
                    header.begin(),
                    header.end());
              },
              true),
          Field(&MacSuccessArgs::algo, std::string(kAlgo)),
          Field(&MacSuccessArgs::messageSize, 5u),
          Field(&MacSuccessArgs::macSize, header.size() + kTagSize),
          Field(&MacSuccessArgs::durationUsec, Ge(0)))))
      .Times(1);

  crypto->mac("hello");
}

TEST(MacCryptoLoggingTest, macCallsLogMacFailure) {
  std::vector<std::uint8_t> header{0x01};
  std::vector<IMacKeyStates::Key> keys;
  keys.push_back(
      IMacKeyStates::Key{
          .header = header,
          .mac = std::make_unique<FailingMac>(),
          .algo = "failing-mac",
      });
  auto keyStates =
      std::make_unique<MacKeyStates>(std::move(keys), 0 /* currentKeyIndex */);

  auto logger = std::make_unique<StrictMock<MockMacCryptoLogger>>();
  auto* mock = logger.get();
  MacCrypto crypto(std::move(keyStates), std::move(logger));

  EXPECT_CALL(
      *mock,
      logMacFailure(AllOf(
          ResultOf(
              [&header](const MacFailureArgs& a) {
                return std::equal(
                    a.header.begin(),
                    a.header.end(),
                    header.begin(),
                    header.end());
              },
              true),
          Field(&MacFailureArgs::algo, "failing-mac"),
          Field(&MacFailureArgs::messageSize, 5u),
          Field(&MacFailureArgs::exceptionType, &typeid(CryptoException)),
          Field(&MacFailureArgs::durationUsec, Ge(0)))))
      .Times(1);

  std::vector<std::uint8_t> message{'H', 'e', 'l', 'l', 'o'};
  EXPECT_THROW(crypto.mac(message), std::runtime_error);
}

TEST(MacCryptoLoggingTest, isValidMacCallsLogIsValidMacSuccessWhenValid) {
  std::vector<std::uint8_t> header{0x01, 0x02};
  auto [crypto, mock] = makeCryptoWithLogger(header, randomKey());

  EXPECT_CALL(*mock, logMacSuccess(_)).Times(1);

  EXPECT_CALL(
      *mock,
      logIsValidMacSuccess(AllOf(
          ResultOf(
              [&header](const IsValidMacSuccessArgs& a) {
                return std::equal(
                    a.header.begin(),
                    a.header.end(),
                    header.begin(),
                    header.end());
              },
              true),
          Field(&IsValidMacSuccessArgs::algo, std::string(kAlgo)),
          Field(&IsValidMacSuccessArgs::messageSize, 5u),
          Field(&IsValidMacSuccessArgs::isValid, true),
          Field(&IsValidMacSuccessArgs::durationUsec, Ge(0)))))
      .Times(1);

  std::vector<std::uint8_t> message{'H', 'e', 'l', 'l', 'o'};
  auto macTag = crypto->mac(message);
  EXPECT_TRUE(crypto->isValidMac(message, macTag));
}

TEST(MacCryptoLoggingTest, isValidMacCallsLogIsValidMacSuccessWhenInvalid) {
  std::vector<std::uint8_t> header{0x01};
  auto [crypto, mock] = makeCryptoWithLogger(header, randomKey());

  std::vector<std::uint8_t> badMac(1 + kTagSize, 0x00);
  badMac[0] = 0x01;

  EXPECT_CALL(
      *mock,
      logIsValidMacSuccess(AllOf(
          ResultOf(
              [&header](const IsValidMacSuccessArgs& a) {
                return std::equal(
                    a.header.begin(),
                    a.header.end(),
                    header.begin(),
                    header.end());
              },
              true),
          Field(&IsValidMacSuccessArgs::algo, std::string(kAlgo)),
          Field(&IsValidMacSuccessArgs::messageSize, 5u),
          Field(&IsValidMacSuccessArgs::isValid, false),
          Field(&IsValidMacSuccessArgs::durationUsec, Ge(0)))))
      .Times(1);

  std::vector<std::uint8_t> message{'H', 'e', 'l', 'l', 'o'};
  EXPECT_FALSE(crypto->isValidMac(message, badMac));
}

TEST(MacCryptoLoggingTest, isValidMacFailureWithMultipleMatchingHeaders) {
  std::vector<std::uint8_t> header{0x01};
  std::vector<IMacKeyStates::Key> keys;
  keys.push_back(
      IMacKeyStates::Key{
          .header = header,
          .mac = algos::mac::hmac_sha256::make(randomKey()),
          .algo = std::string(kAlgo),
      });
  keys.push_back(
      IMacKeyStates::Key{
          .header = header,
          .mac = algos::mac::hmac_sha256::make(randomKey()),
          .algo = std::string(kAlgo),
      });
  auto keyStates =
      std::make_unique<MacKeyStates>(std::move(keys), 0 /* currentKeyIndex */);

  auto logger = std::make_unique<StrictMock<MockMacCryptoLogger>>();
  auto* mock = logger.get();
  MacCrypto crypto(std::move(keyStates), std::move(logger));

  std::vector<std::uint8_t> badMac(1 + kTagSize, 0x00);
  badMac[0] = 0x01;

  EXPECT_CALL(
      *mock,
      logIsValidMacSuccess(AllOf(
          ResultOf(
              [](const IsValidMacSuccessArgs& a) { return a.header.empty(); },
              true),
          Field(&IsValidMacSuccessArgs::algo, ""),
          Field(&IsValidMacSuccessArgs::messageSize, 5u),
          Field(&IsValidMacSuccessArgs::isValid, false),
          Field(&IsValidMacSuccessArgs::durationUsec, Ge(0)))))
      .Times(1);

  std::vector<std::uint8_t> message{'H', 'e', 'l', 'l', 'o'};
  EXPECT_FALSE(crypto.isValidMac(message, badMac));
}

TEST(MacCryptoLoggingTest, isValidMacStringCallsLogIsValidMacSuccess) {
  std::vector<std::uint8_t> header{0x01};
  auto [crypto, mock] = makeCryptoWithLogger(header, randomKey());

  EXPECT_CALL(*mock, logMacSuccess(_)).Times(1);

  EXPECT_CALL(
      *mock,
      logIsValidMacSuccess(AllOf(
          Field(&IsValidMacSuccessArgs::isValid, true),
          Field(&IsValidMacSuccessArgs::durationUsec, Ge(0)))))
      .Times(1);

  auto macTag = crypto->mac("hello");
  EXPECT_TRUE(crypto->isValidMac("hello", macTag));
}

} // namespace
} // namespace cryptz
