// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/mac/MacCrypto.h"

#include <algorithm>
#include <cstdint>
#include <memory>
#include <vector>

#include <openssl/rand.h>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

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

std::vector<std::uint8_t> randomKey() {
  std::vector<std::uint8_t> key(32);
  RAND_bytes(key.data(), static_cast<int>(key.size()));
  return key;
}

std::unique_ptr<MacCrypto> makeCrypto(
    std::vector<std::uint8_t> header,
    std::vector<std::uint8_t> key) {
  std::vector<IMacKeyStates::Key> keys;
  keys.push_back(
      IMacKeyStates::Key{
          .header = std::move(header),
          .mac = algos::mac::hmac_sha256::make(key),
          .algo = "hmac-sha256",
      });
  auto keyStates =
      std::make_unique<MacKeyStates>(std::move(keys), 0 /* currentKeyIndex */);
  return std::make_unique<MacCrypto>(std::move(keyStates));
}

TEST(MacCryptoTest, MacAndValidateRoundTrip) {
  auto crypto = makeCrypto({0x01, 0x02}, randomKey());

  std::vector<std::uint8_t> message{'H', 'e', 'l', 'l', 'o'};

  auto mac = crypto->mac(message);
  EXPECT_TRUE(crypto->isValidMac(message, mac));
}

TEST(MacCryptoTest, MacAndValidateStringRoundTrip) {
  auto crypto = makeCrypto({0x01}, randomKey());

  auto mac = crypto->mac("Hello, World!");
  EXPECT_TRUE(crypto->isValidMac("Hello, World!", mac));
}

TEST(MacCryptoTest, MacAndValidateEmptyMessage) {
  auto crypto = makeCrypto({0x01}, randomKey());

  std::vector<std::uint8_t> message;

  auto mac = crypto->mac(message);
  EXPECT_TRUE(crypto->isValidMac(message, mac));
}

TEST(MacCryptoTest, MacStartsWithHeader) {
  std::vector<std::uint8_t> header{0xCA, 0xFE};
  auto crypto = makeCrypto(header, randomKey());

  std::vector<std::uint8_t> message{'t', 'e', 's', 't'};

  auto mac = crypto->mac(message);

  ASSERT_GE(mac.size(), header.size());
  EXPECT_TRUE(std::equal(header.begin(), header.end(), mac.begin()));
}

TEST(MacCryptoTest, ValidateWithWrongMessageFails) {
  auto crypto = makeCrypto({0x01}, randomKey());

  std::vector<std::uint8_t> message{'d', 'a', 't', 'a'};
  std::vector<std::uint8_t> wrongMessage{'b', 'a', 'd'};

  auto mac = crypto->mac(message);

  EXPECT_FALSE(crypto->isValidMac(wrongMessage, mac));
}

TEST(MacCryptoTest, ValidateWithNoMatchingHeaderFails) {
  auto crypto = makeCrypto({0x01}, randomKey());

  std::vector<std::uint8_t> message{'d', 'a', 't', 'a'};

  auto mac = crypto->mac(message);

  mac[0] = 0xFF;

  EXPECT_FALSE(crypto->isValidMac(message, mac));
}

TEST(MacCryptoTest, ValidateSelectsCorrectKeyByHeader) {
  auto key1 = randomKey();
  auto key2 = randomKey();

  std::vector<std::uint8_t> header1{0x01};
  std::vector<std::uint8_t> header2{0x02};

  auto crypto1 = makeCrypto(header1, key1);
  std::vector<std::uint8_t> message{'t', 'e', 's', 't'};
  auto mac = crypto1->mac(message);

  std::vector<IMacKeyStates::Key> keys;
  keys.push_back(
      IMacKeyStates::Key{
          .header = header2,
          .mac = algos::mac::hmac_sha256::make(key2),
          .algo = "hmac-sha256",
      });
  keys.push_back(
      IMacKeyStates::Key{
          .header = header1,
          .mac = algos::mac::hmac_sha256::make(key1),
          .algo = "hmac-sha256",
      });
  auto keyStates =
      std::make_unique<MacKeyStates>(std::move(keys), 0 /* currentKeyIndex */);
  MacCrypto crypto2(std::move(keyStates));

  EXPECT_TRUE(crypto2.isValidMac(message, mac));
}

TEST(MacCryptoTest, ValidateSucceedsWithDuplicateHeaders) {
  auto correctKey = randomKey();
  auto wrongKey = randomKey();
  std::vector<std::uint8_t> header{0x01};

  auto crypto1 = makeCrypto(header, correctKey);
  std::vector<std::uint8_t> message{'t', 'e', 's', 't'};
  auto mac = crypto1->mac(message);

  std::vector<IMacKeyStates::Key> keys;
  keys.push_back(
      IMacKeyStates::Key{
          .header = header,
          .mac = algos::mac::hmac_sha256::make(wrongKey),
          .algo = "hmac-sha256",
      });
  keys.push_back(
      IMacKeyStates::Key{
          .header = header,
          .mac = algos::mac::hmac_sha256::make(correctKey),
          .algo = "hmac-sha256",
      });
  auto keyStates =
      std::make_unique<MacKeyStates>(std::move(keys), 0 /* currentKeyIndex */);
  MacCrypto crypto2(std::move(keyStates));

  EXPECT_TRUE(crypto2.isValidMac(message, mac));

  std::vector<IMacKeyStates::Key> keys2;
  keys2.push_back(
      IMacKeyStates::Key{
          .header = header,
          .mac = algos::mac::hmac_sha256::make(correctKey),
          .algo = "hmac-sha256",
      });
  keys2.push_back(
      IMacKeyStates::Key{
          .header = header,
          .mac = algos::mac::hmac_sha256::make(wrongKey),
          .algo = "hmac-sha256",
      });
  auto keyStates2 =
      std::make_unique<MacKeyStates>(std::move(keys2), 0 /* currentKeyIndex */);
  MacCrypto crypto3(std::move(keyStates2));

  EXPECT_TRUE(crypto3.isValidMac(message, mac));
}

TEST(MacCryptoTest, ConstructorThrowsOnNullKeyStates) {
  EXPECT_THROW(MacCrypto(nullptr), CryptoInitializationException);
}

TEST(MacCryptoTest, PerCallMacAndValidateWithLogger) {
  auto crypto = makeCrypto({0x01, 0x02}, randomKey());

  StrictMock<MockMacCryptoLogger> macLogger;
  EXPECT_CALL(macLogger, logMacSuccess(_)).Times(1);

  std::vector<std::uint8_t> message{'H', 'e', 'l', 'l', 'o'};
  auto macTag = crypto->mac(message, &macLogger);

  StrictMock<MockMacCryptoLogger> validateLogger;
  EXPECT_CALL(validateLogger, logIsValidMacSuccess(_)).Times(1);

  EXPECT_TRUE(crypto->isValidMac(message, macTag, &validateLogger));
}

TEST(MacCryptoTest, PerCallMacStringWithLogger) {
  auto crypto = makeCrypto({0x01}, randomKey());

  StrictMock<MockMacCryptoLogger> macLogger;
  EXPECT_CALL(macLogger, logMacSuccess(_)).Times(1);

  auto macTag = crypto->mac("hello", &macLogger);
  EXPECT_FALSE(macTag.empty());
}

TEST(MacCryptoTest, PerCallMacWithNullLoggerFallsBackToDefault) {
  auto crypto = makeCrypto({0x01}, randomKey());

  std::vector<std::uint8_t> message{'t', 'e', 's', 't'};
  auto macTag = crypto->mac(message, nullptr);

  EXPECT_TRUE(crypto->isValidMac(message, macTag, nullptr));
}

TEST(MacCryptoTest, PerCallIsValidMacStringWithLogger) {
  auto crypto = makeCrypto({0x01}, randomKey());

  StrictMock<MockMacCryptoLogger> macLogger;
  EXPECT_CALL(macLogger, logMacSuccess(_)).Times(1);

  auto macTag = crypto->mac("hello", &macLogger);

  StrictMock<MockMacCryptoLogger> validateLogger;
  EXPECT_CALL(validateLogger, logIsValidMacSuccess(_)).Times(1);

  EXPECT_TRUE(crypto->isValidMac("hello", macTag, &validateLogger));
}

class FailingMac : public algos::mac::Mac {
 public:
  [[nodiscard]] bool mac(std::span<const std::uint8_t>, std::span<std::uint8_t>)
      const noexcept override {
    return false;
  }

  [[nodiscard]] bool isValidMac(
      std::span<const std::uint8_t>,
      std::span<const std::uint8_t>) const noexcept override {
    return false;
  }

  [[nodiscard]] std::size_t tagSize() const noexcept override {
    return 32;
  }
};

TEST(MacCryptoTest, PerCallMacFailureCallsLogger) {
  std::vector<std::uint8_t> header{0x01};
  std::vector<IMacKeyStates::Key> keys;
  keys.push_back(
      IMacKeyStates::Key{
          .header = header,
          .mac = std::make_unique<FailingMac>(),
          .algo = "failing-mac",
      });
  auto keyStates = std::make_unique<MacKeyStates>(std::move(keys), 0);
  MacCrypto crypto(std::move(keyStates));

  StrictMock<MockMacCryptoLogger> logger;
  EXPECT_CALL(
      logger,
      logMacFailure(
          Field(&MacFailureArgs::exceptionType, &typeid(CryptoException))))
      .Times(1);

  std::vector<std::uint8_t> message{'H', 'e', 'l', 'l', 'o'};
  EXPECT_THROW(crypto.mac(message, &logger), CryptoException);
}

TEST(MacCryptoTest, TwoArgOverloadUsesMemberLogger) {
  auto aead = algos::mac::hmac_sha256::make(randomKey());
  std::vector<IMacKeyStates::Key> keys;
  keys.push_back(
      IMacKeyStates::Key{
          .header = std::vector<std::uint8_t>{0x01},
          .mac = std::move(aead),
          .algo = "hmac-sha256",
      });
  auto keyStates = std::make_unique<MacKeyStates>(std::move(keys), 0);

  auto memberLogger = std::make_unique<StrictMock<MockMacCryptoLogger>>();
  auto* memberMock = memberLogger.get();
  MacCrypto crypto(std::move(keyStates), std::move(memberLogger));

  EXPECT_CALL(*memberMock, logMacSuccess(_)).Times(1);
  EXPECT_CALL(*memberMock, logIsValidMacSuccess(_)).Times(1);

  std::vector<std::uint8_t> message{'t', 'e', 's', 't'};
  auto macTag = crypto.mac(message);
  EXPECT_TRUE(crypto.isValidMac(message, macTag));
}

} // namespace
} // namespace cryptz
