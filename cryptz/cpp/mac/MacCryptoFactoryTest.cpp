// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/mac/MacCryptoFactory.h"

#include <cstdint>
#include <memory>
#include <string_view>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "xsec_crypto/cryptz/cpp/common/IKeysetLoader.h"
#include "xsec_crypto/cryptz/cpp/logging/MockMacCryptoLogger.h"
#include "xsec_crypto/cryptz/cpp/mac/MacConstants.h"
#include "xsec_crypto/cryptz/cpp/memory/SecureBytes.h"

using namespace ::testing;

namespace cryptz {
namespace {

memory::SecureBytes makeTestKeyBytes(std::uint8_t seed, size_t size = 32) {
  memory::SecureBytes key(size);
  for (size_t i = 0; i < size; ++i) {
    key[i] = static_cast<std::uint8_t>(seed + i);
  }
  return key;
}

std::unique_ptr<Keyset> makeTestKeyset(
    const memory::SecureBytes& rawKey,
    std::string algorithm = "hmac-sha256") {
  Key key{
      .algorithm = std::move(algorithm),
      .keyBytes = rawKey,
      .prefix = {0x43, 0x01, 0x01},
  };
  std::vector<Key> keys;
  keys.push_back(std::move(key));
  return std::make_unique<Keyset>(Keyset{std::move(keys), 0});
}

class MockKeysetLoader : public IKeysetLoader {
 public:
  MOCK_METHOD(
      std::unique_ptr<Keyset>,
      load,
      (std::string_view identifier),
      (override));
};

TEST(MacCryptoFactoryTest, MacVerifyRoundTrip) {
  auto mockLoader = std::make_unique<StrictMock<MockKeysetLoader>>();
  auto* loaderPtr = mockLoader.get();

  auto keyBytes = makeTestKeyBytes(0x20);

  EXPECT_CALL(*loaderPtr, load(_)).WillOnce([&](std::string_view) {
    return makeTestKeyset(keyBytes);
  });

  MacCryptoFactory factory(std::move(mockLoader));
  auto crypto = factory.make("TEST_PROJECT_1");

  std::string message = "hello world";

  auto tag = crypto->mac(message);
  EXPECT_TRUE(crypto->isValidMac(message, tag));
}

TEST(MacCryptoFactoryTest, MakeCallsLoaderWithIdentifier) {
  auto mockLoader = std::make_unique<StrictMock<MockKeysetLoader>>();
  auto* loaderPtr = mockLoader.get();

  auto keyBytes = makeTestKeyBytes(0x30);

  EXPECT_CALL(*loaderPtr, load(std::string_view("TEST_PROJECT_2")))
      .WillOnce([&](std::string_view) { return makeTestKeyset(keyBytes); });

  MacCryptoFactory factory(std::move(mockLoader));
  factory.make("TEST_PROJECT_2");
}

TEST(MacCryptoFactoryTest, MakeMultipleProjects) {
  auto mockLoader = std::make_unique<StrictMock<MockKeysetLoader>>();
  auto* loaderPtr = mockLoader.get();

  auto keyBytesA = makeTestKeyBytes(0x10);
  auto keyBytesB = makeTestKeyBytes(0x20);

  EXPECT_CALL(*loaderPtr, load(std::string_view("TEST_PROJECT_3")))
      .WillOnce([&](std::string_view) { return makeTestKeyset(keyBytesA); });

  EXPECT_CALL(*loaderPtr, load(std::string_view("TEST_PROJECT_4")))
      .WillOnce([&](std::string_view) { return makeTestKeyset(keyBytesB); });

  MacCryptoFactory factory(std::move(mockLoader));
  auto cryptoA = factory.make("TEST_PROJECT_3");
  auto cryptoB = factory.make("TEST_PROJECT_4");

  ASSERT_NE(cryptoA, nullptr);
  ASSERT_NE(cryptoB, nullptr);

  // Different keys means cross-verify should fail.
  std::string message = "test data";

  auto tagA = cryptoA->mac(message);
  EXPECT_FALSE(cryptoB->isValidMac(message, tagA));
}

TEST(MacCryptoFactoryTest, MakeSupportsAllAlgos) {
  // sanity check all the supported algorithms are supported

  // convenience struct for iterating over all supported algos
  struct AlgoConfig {
    std::string_view algorithm;
    size_t keySize;
  };

  const std::vector<AlgoConfig> algos = {
      {kHmacSha256, 32},
      {kSivMac, 32},
  };

  for (const auto& [algorithm, keySize] : algos) {
    auto mockLoader = std::make_unique<StrictMock<MockKeysetLoader>>();

    auto keyBytes = makeTestKeyBytes(0x50 /* seed */, keySize);

    EXPECT_CALL(*mockLoader, load(_)).WillOnce([&](std::string_view) {
      return makeTestKeyset(keyBytes, std::string(algorithm));
    });

    MacCryptoFactory factory(std::move(mockLoader));
    auto crypto = factory.make("TEST_PROJECT");
    ASSERT_NE(crypto, nullptr);
  }
}

TEST(MacCryptoFactoryTest, UnsupportedAlgorithmThrows) {
  auto mockLoader = std::make_unique<StrictMock<MockKeysetLoader>>();
  auto* loaderPtr = mockLoader.get();

  EXPECT_CALL(*loaderPtr, load(_)).WillOnce([](std::string_view) {
    Key key{
        .algorithm = "unsupported-algo",
        .keyBytes = memory::SecureBytes(32, 0x01),
        .prefix = {0x43, 0x01, 0x01},
    };
    std::vector<Key> keys;
    keys.push_back(std::move(key));
    return std::make_unique<Keyset>(Keyset{std::move(keys), 0});
  });

  MacCryptoFactory factory(std::move(mockLoader));
  EXPECT_THROW(factory.make("TEST_PROJECT_1"), std::runtime_error);
}

TEST(MacCryptoFactoryTest, MakeWithLoggerPassesLoggerToMacCrypto) {
  // sanity check that the logger gets passed thru to the MacCrypto object

  auto mockLoader = std::make_unique<StrictMock<MockKeysetLoader>>();
  auto* loaderPtr = mockLoader.get();

  auto keyBytes = makeTestKeyBytes(0x40);

  EXPECT_CALL(*loaderPtr, load(_)).WillOnce([&](std::string_view) {
    return makeTestKeyset(keyBytes);
  });

  auto mockLogger = std::make_unique<StrictMock<MockMacCryptoLogger>>();
  auto* loggerPtr = mockLogger.get();

  MacCryptoFactory factory(std::move(mockLoader));
  auto crypto = factory.make("TEST_PROJECT_5", std::move(mockLogger));

  EXPECT_CALL(*loggerPtr, logMacSuccess(_)).Times(1);
  EXPECT_CALL(*loggerPtr, logIsValidMacSuccess(_)).Times(1);

  std::string message = "hello world";

  auto tag = crypto->mac(message);
  EXPECT_TRUE(crypto->isValidMac(message, tag));
}

} // namespace
} // namespace cryptz
