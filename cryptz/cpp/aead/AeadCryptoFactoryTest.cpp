// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/aead/AeadCryptoFactory.h"

#include <cstdint>
#include <memory>
#include <string_view>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "xsec_crypto/cryptz/cpp/aead/AeadConstants.h"
#include "xsec_crypto/cryptz/cpp/common/CryptoError.h"
#include "xsec_crypto/cryptz/cpp/common/CryptoException.h"
#include "xsec_crypto/cryptz/cpp/common/IKeysetLoader.h"
#include "xsec_crypto/cryptz/cpp/logging/IAeadCryptoLogger.h"
#include "xsec_crypto/cryptz/cpp/logging/MockAeadCryptoLogger.h"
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
    std::string algorithm = "aes-256-gcm") {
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

TEST(AeadCryptoFactoryTest, EncryptDecryptRoundTrip) {
  auto mockLoader = std::make_unique<StrictMock<MockKeysetLoader>>();
  auto* loaderPtr = mockLoader.get();

  auto keyBytes = makeTestKeyBytes(0x20);

  EXPECT_CALL(*loaderPtr, load(_)).WillOnce([&](std::string_view) {
    return makeTestKeyset(keyBytes);
  });

  AeadCryptoFactory factory(std::move(mockLoader));
  auto crypto = factory.make("TEST_PROJECT_1");

  std::string plaintext = "hello world";
  std::string aad = "associated data";

  auto ciphertext = crypto->encrypt(plaintext, aad);
  auto decrypted = crypto->decrypt(ciphertext, aad);
  EXPECT_EQ(decrypted, plaintext);
}

TEST(AeadCryptoFactoryTest, MakeCallsLoaderWithIdentifier) {
  auto mockLoader = std::make_unique<StrictMock<MockKeysetLoader>>();
  auto* loaderPtr = mockLoader.get();

  auto keyBytes = makeTestKeyBytes(0x30);

  EXPECT_CALL(*loaderPtr, load(std::string_view("TEST_PROJECT_2")))
      .WillOnce([&](std::string_view) { return makeTestKeyset(keyBytes); });

  AeadCryptoFactory factory(std::move(mockLoader));
  factory.make("TEST_PROJECT_2");
}

TEST(AeadCryptoFactoryTest, MakeMultipleProjects) {
  auto mockLoader = std::make_unique<StrictMock<MockKeysetLoader>>();
  auto* loaderPtr = mockLoader.get();

  auto keyBytesA = makeTestKeyBytes(0x10);
  auto keyBytesB = makeTestKeyBytes(0x20);

  EXPECT_CALL(*loaderPtr, load(std::string_view("TEST_PROJECT_3")))
      .WillOnce([&](std::string_view) { return makeTestKeyset(keyBytesA); });

  EXPECT_CALL(*loaderPtr, load(std::string_view("TEST_PROJECT_4")))
      .WillOnce([&](std::string_view) { return makeTestKeyset(keyBytesB); });

  AeadCryptoFactory factory(std::move(mockLoader));
  auto cryptoA = factory.make("TEST_PROJECT_3");
  auto cryptoB = factory.make("TEST_PROJECT_4");

  ASSERT_NE(cryptoA, nullptr);
  ASSERT_NE(cryptoB, nullptr);

  // Different keys means cross-decrypt should fail.
  std::string plaintext = "test data";
  std::string aad;

  auto ciphertext = cryptoA->encrypt(plaintext, aad);
  EXPECT_THROW(cryptoB->decrypt(ciphertext, aad), std::runtime_error);
}

TEST(AeadCryptoFactoryTest, MakeSupportsAllAlgos) {
  // sanity check all the supported algorithms are supported

  // convenience struct for iterating over all supported algos
  struct AlgoConfig {
    std::string_view algorithm;
    size_t keySize;
  };

  const std::vector<AlgoConfig> algos = {
      {kAes256Gcm, 32},
      {kAes256GcmSiv, 32},
      {kAes256GcmDndk, 32},
  };

  for (const auto& [algorithm, keySize] : algos) {
    auto mockLoader = std::make_unique<StrictMock<MockKeysetLoader>>();

    auto keyBytes = makeTestKeyBytes(0x50 /* seed */, keySize);

    EXPECT_CALL(*mockLoader, load(_)).WillOnce([&](std::string_view) {
      return makeTestKeyset(keyBytes, std::string(algorithm));
    });

    AeadCryptoFactory factory(std::move(mockLoader));
    auto crypto = factory.make("TEST_PROJECT");
    ASSERT_NE(crypto, nullptr);
  }
}

TEST(AeadCryptoFactoryTest, UnsupportedAlgorithmThrows) {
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

  AeadCryptoFactory factory(std::move(mockLoader));
  EXPECT_THROW(factory.make("TEST_PROJECT_1"), std::runtime_error);
}

TEST(AeadCryptoFactoryTest, WrongSizeKeyThrows) {
  auto mockLoader = std::make_unique<StrictMock<MockKeysetLoader>>();
  auto* loaderPtr = mockLoader.get();

  // 16-byte key is wrong for aes-256-gcm (needs 32)
  auto shortKey = makeTestKeyBytes(0x60, 16);

  EXPECT_CALL(*loaderPtr, load(_)).WillOnce([&](std::string_view) {
    return makeTestKeyset(shortKey);
  });

  AeadCryptoFactory factory(std::move(mockLoader));
  EXPECT_THROW(factory.make("TEST_PROJECT_BAD_KEY"), CryptoException);
}

TEST(AeadCryptoFactoryTest, MakeNoThrowEncryptDecryptRoundTrip) {
  AeadCryptoFactory factory(/* loader = */ nullptr);
  auto crypto = factory.makeNoThrow(makeTestKeyset(makeTestKeyBytes(0x20)));
  ASSERT_NE(crypto, nullptr);

  std::string plaintext = "hello world";
  std::string aad = "associated data";

  auto ciphertext = crypto->encryptNoThrow(plaintext, aad);
  ASSERT_TRUE(ciphertext.hasValue());
  auto decrypted = crypto->decryptNoThrow(ciphertext.value(), aad);
  ASSERT_TRUE(decrypted.hasValue());
  EXPECT_EQ(decrypted.value(), plaintext);
}

TEST(AeadCryptoFactoryTest, MakeNoThrowDecryptWithWrongKeyReturnsError) {
  AeadCryptoFactory factory(/* loader = */ nullptr);
  auto cryptoA = factory.makeNoThrow(makeTestKeyset(makeTestKeyBytes(0x10)));
  auto cryptoB = factory.makeNoThrow(makeTestKeyset(makeTestKeyBytes(0x20)));

  std::string plaintext = "test data";
  auto ciphertext = cryptoA->encryptNoThrow(plaintext, "");
  ASSERT_TRUE(ciphertext.hasValue());

  // Same prefix, different key: the header matches but authentication fails.
  auto decrypted = cryptoB->decryptNoThrow(ciphertext.value(), "");
  EXPECT_FALSE(decrypted.hasValue());
  EXPECT_EQ(decrypted.error(), CryptoError::DecryptionFailed);
}

TEST(AeadCryptoFactoryTest, MakeNoThrowNullKeysetReturnsNull) {
  AeadCryptoFactory factory(/* loader = */ nullptr);
  EXPECT_EQ(factory.makeNoThrow(std::unique_ptr<Keyset>(nullptr)), nullptr);
}

TEST(AeadCryptoFactoryTest, MakeNoThrowUnsupportedAlgorithmReturnsNull) {
  Key key{
      .algorithm = "unsupported-algo",
      .keyBytes = memory::SecureBytes(32, 0x01),
      .prefix = {0x43, 0x01, 0x01},
  };
  std::vector<Key> keys;
  keys.push_back(std::move(key));
  auto keyset = std::make_unique<Keyset>(Keyset{std::move(keys), 0});

  AeadCryptoFactory factory(/* loader = */ nullptr);
  EXPECT_EQ(factory.makeNoThrow(std::move(keyset)), nullptr);
}

TEST(AeadCryptoFactoryTest, MakeWithLoggerPassesLoggerToAeadCrypto) {
  // sanity check that the logger gets passed thru to the AeadCrypto object

  auto mockLoader = std::make_unique<StrictMock<MockKeysetLoader>>();
  auto* loaderPtr = mockLoader.get();

  auto keyBytes = makeTestKeyBytes(0x40);

  EXPECT_CALL(*loaderPtr, load(_)).WillOnce([&](std::string_view) {
    return makeTestKeyset(keyBytes);
  });

  auto mockLogger = std::make_unique<StrictMock<MockAeadCryptoLogger>>();
  // We grab a raw ptr here since the unique_ptr will get passed thru the
  // factory. The raw ptr is needed below for testing against expected behavior,
  // since we need a reference to the mocked object
  auto* loggerPtr = mockLogger.get();

  AeadCryptoFactory factory(std::move(mockLoader));
  auto crypto = factory.make("TEST_PROJECT_5", std::move(mockLogger));

  EXPECT_CALL(*loggerPtr, logEncryptSuccess(_)).Times(1);
  EXPECT_CALL(*loggerPtr, logDecryptSuccess(_)).Times(1);

  std::string plaintext = "hello world";
  std::string aad = "extra";

  auto ciphertext = crypto->encrypt(plaintext, aad);
  auto decrypted = crypto->decrypt(ciphertext, aad);
  EXPECT_EQ(decrypted, plaintext);
}

} // namespace
} // namespace cryptz
