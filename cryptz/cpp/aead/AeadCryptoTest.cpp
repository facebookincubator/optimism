// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/aead/AeadCrypto.h"

#include <algorithm>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include <openssl/rand.h>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "xsec_crypto/cryptz/cpp/aead/AeadKeyStates.h"
#include "xsec_crypto/cryptz/cpp/algos/aead/Aead.h"
#include "xsec_crypto/cryptz/cpp/algos/aead/aes256gcm/Aes256Gcm.h"
#include "xsec_crypto/cryptz/cpp/common/CryptoException.h"
#include "xsec_crypto/cryptz/cpp/logging/IAeadCryptoLogger.h"
#include "xsec_crypto/cryptz/cpp/logging/MockAeadCryptoLogger.h"

using namespace ::testing;

namespace cryptz {
namespace {

std::vector<std::uint8_t> randomKey() {
  std::vector<std::uint8_t> key(32);
  RAND_bytes(key.data(), static_cast<int>(key.size()));
  return key;
}

std::unique_ptr<AeadCrypto> makeCrypto(
    std::vector<std::uint8_t> header,
    std::vector<std::uint8_t> key) {
  auto aead = algos::aead::aes256gcm::make(key);
  std::vector<IAeadKeyStates::Key> keys;
  keys.emplace_back(std::move(header), std::move(aead));
  auto keyStates =
      std::make_unique<AeadKeyStates>(std::move(keys), 0 /* currentKeyIndex */);
  return std::make_unique<AeadCrypto>(std::move(keyStates));
}

TEST(AeadCryptoTest, EncryptDecryptRoundTrip) {
  auto crypto = makeCrypto({0x01, 0x02}, randomKey());

  std::vector<std::uint8_t> plaintext{'H', 'e', 'l', 'l', 'o'};
  std::vector<std::uint8_t> aad{0xAA, 0xBB};

  auto ciphertext = crypto->encrypt(plaintext, aad);
  auto decrypted = crypto->decrypt(ciphertext, aad);

  EXPECT_EQ(decrypted, plaintext);
}

TEST(AeadCryptoTest, EncryptDecryptStringRoundTrip) {
  auto crypto = makeCrypto({0x01}, randomKey());

  auto ciphertext = crypto->encrypt("Hello, World!", "aad");
  auto decrypted = crypto->decrypt(ciphertext, "aad");

  EXPECT_EQ(decrypted, "Hello, World!");
}

TEST(AeadCryptoTest, EncryptDecryptEmptyPlaintext) {
  auto crypto = makeCrypto({0x01}, randomKey());

  std::vector<std::uint8_t> plaintext;
  std::vector<std::uint8_t> aad;

  auto ciphertext = crypto->encrypt(plaintext, aad);
  auto decrypted = crypto->decrypt(ciphertext, aad);

  EXPECT_EQ(decrypted, plaintext);
}

TEST(AeadCryptoTest, CiphertextStartsWithHeader) {
  std::vector<std::uint8_t> header{0xCA, 0xFE};
  auto crypto = makeCrypto(header, randomKey());

  std::vector<std::uint8_t> plaintext{'t', 'e', 's', 't'};
  std::vector<std::uint8_t> aad;

  auto ciphertext = crypto->encrypt(plaintext, aad);

  ASSERT_GE(ciphertext.size(), header.size());
  EXPECT_TRUE(std::equal(header.begin(), header.end(), ciphertext.begin()));
}

TEST(AeadCryptoTest, DecryptWithWrongAadFails) {
  auto crypto = makeCrypto({0x01}, randomKey());

  std::vector<std::uint8_t> plaintext{'d', 'a', 't', 'a'};
  std::vector<std::uint8_t> aad{0x01};
  std::vector<std::uint8_t> wrongAad{0x02};

  auto ciphertext = crypto->encrypt(plaintext, aad);

  EXPECT_THROW(crypto->decrypt(ciphertext, wrongAad), CryptoException);
}

TEST(AeadCryptoTest, DecryptWithNoMatchingHeaderFails) {
  auto crypto = makeCrypto({0x01}, randomKey());

  std::vector<std::uint8_t> plaintext{'d', 'a', 't', 'a'};
  std::vector<std::uint8_t> aad;

  auto ciphertext = crypto->encrypt(plaintext, aad);

  // Mutate the header so it no longer matches any key.
  ciphertext[0] = 0xFF;

  EXPECT_THROW(crypto->decrypt(ciphertext, aad), CryptoMissingKeyException);
}

TEST(AeadCryptoTest, DecryptSelectsCorrectKeyByHeader) {
  auto key1 = randomKey();
  auto key2 = randomKey();

  std::vector<std::uint8_t> header1{0x01};
  std::vector<std::uint8_t> header2{0x02};

  // Encrypt with key1/header1
  auto crypto1 = makeCrypto(header1, key1);
  std::vector<std::uint8_t> plaintext{'t', 'e', 's', 't'};
  std::vector<std::uint8_t> aad;
  auto ciphertext = crypto1->encrypt(plaintext, aad);

  // Build a crypto with both keys, setting key2 as the "current" key
  std::vector<IAeadKeyStates::Key> keys;
  keys.emplace_back(header2, algos::aead::aes256gcm::make(key2));
  keys.emplace_back(header1, algos::aead::aes256gcm::make(key1));
  auto keyStates =
      std::make_unique<AeadKeyStates>(std::move(keys), 0 /* currentKeyIndex */);
  AeadCrypto crypto2(std::move(keyStates));

  // Should find key1 by header match and decrypt successfully
  auto decrypted = crypto2.decrypt(ciphertext, aad);
  EXPECT_EQ(decrypted, plaintext);
}

TEST(AeadCryptoTest, DecryptSucceedsWithDuplicateHeaders) {
  // Headers are not guaranteed to be unique across keys. When multiple keys
  // share the same header, decrypt should try each matching key until one
  // succeeds.
  auto correctKey = randomKey();
  auto wrongKey = randomKey();
  std::vector<std::uint8_t> header{0x01};

  // Encrypt with the correct key.
  auto crypto1 = makeCrypto(header, correctKey);
  std::vector<std::uint8_t> plaintext{'t', 'e', 's', 't'};
  std::vector<std::uint8_t> aad;
  auto ciphertext = crypto1->encrypt(plaintext, aad);

  // Build a crypto object with two keys sharing the same header.
  std::vector<IAeadKeyStates::Key> keys;
  keys.emplace_back(header, algos::aead::aes256gcm::make(wrongKey));
  keys.emplace_back(header, algos::aead::aes256gcm::make(correctKey));
  auto keyStates =
      std::make_unique<AeadKeyStates>(std::move(keys), 0 /* currentKeyIndex */);
  AeadCrypto crypto2(std::move(keyStates));

  auto decrypted = crypto2.decrypt(ciphertext, aad);
  EXPECT_EQ(decrypted, plaintext);

  // Flip the key order — correct key first, wrong key second.
  std::vector<IAeadKeyStates::Key> keys2;
  keys2.emplace_back(header, algos::aead::aes256gcm::make(correctKey));
  keys2.emplace_back(header, algos::aead::aes256gcm::make(wrongKey));
  auto keyStates2 = std::make_unique<AeadKeyStates>(
      std::move(keys2), 0 /* currentKeyIndex */);
  AeadCrypto crypto3(std::move(keyStates2));

  auto decrypted2 = crypto3.decrypt(ciphertext, aad);
  EXPECT_EQ(decrypted2, plaintext);
}

TEST(AeadCryptoTest, ConstructorThrowsOnNullKeyStates) {
  EXPECT_THROW(AeadCrypto(nullptr), CryptoInitializationException);
}

TEST(AeadCryptoTest, PerCallEncryptDecryptWithLogger) {
  auto crypto = makeCrypto({0x01, 0x02}, randomKey());

  StrictMock<MockAeadCryptoLogger> encryptLogger;
  EXPECT_CALL(encryptLogger, logEncryptSuccess(_)).Times(1);

  std::vector<std::uint8_t> plaintext{'H', 'e', 'l', 'l', 'o'};
  std::vector<std::uint8_t> aad{0xAA};
  auto ciphertext = crypto->encrypt(plaintext, aad, &encryptLogger);

  StrictMock<MockAeadCryptoLogger> decryptLogger;
  EXPECT_CALL(decryptLogger, logDecryptSuccess(_)).Times(1);

  auto decrypted = crypto->decrypt(ciphertext, aad, &decryptLogger);
  EXPECT_EQ(decrypted, plaintext);
}

TEST(AeadCryptoTest, PerCallEncryptDecryptStringWithLogger) {
  auto crypto = makeCrypto({0x01}, randomKey());

  StrictMock<MockAeadCryptoLogger> encryptLogger;
  EXPECT_CALL(encryptLogger, logEncryptSuccess(_)).Times(1);

  auto ciphertext = crypto->encrypt("hello", "aad", &encryptLogger);

  StrictMock<MockAeadCryptoLogger> decryptLogger;
  EXPECT_CALL(decryptLogger, logDecryptSuccess(_)).Times(1);

  auto decrypted = crypto->decrypt(ciphertext, "aad", &decryptLogger);
  EXPECT_EQ(decrypted, "hello");
}

class FailingAead : public algos::aead::Aead {
 public:
  [[nodiscard]] bool encrypt(
      std::span<const std::uint8_t>,
      std::span<const std::uint8_t>,
      std::span<const std::uint8_t>,
      std::span<std::uint8_t>,
      std::span<std::uint8_t>) const noexcept override {
    return false;
  }
  [[nodiscard]] bool decrypt(
      std::span<const std::uint8_t>,
      std::span<const std::uint8_t>,
      std::span<const std::uint8_t>,
      std::span<const std::uint8_t>,
      std::span<std::uint8_t>) const noexcept override {
    return false;
  }
  [[nodiscard]] std::size_t nonceSize() const noexcept override {
    return 12;
  }
  [[nodiscard]] std::size_t tagSize() const noexcept override {
    return 16;
  }
};

TEST(AeadCryptoTest, PerCallEncryptFailureCallsLogger) {
  std::vector<std::uint8_t> header{0x01};
  std::vector<IAeadKeyStates::Key> keys;
  keys.emplace_back(header, std::make_unique<FailingAead>());
  auto keyStates =
      std::make_unique<AeadKeyStates>(std::move(keys), 0 /* currentKeyIndex */);
  AeadCrypto crypto(std::move(keyStates));

  StrictMock<MockAeadCryptoLogger> logger;
  EXPECT_CALL(
      logger,
      logEncryptFailure(
          Field(&EncryptFailureArgs::exceptionType, &typeid(CryptoException))))
      .Times(1);

  std::vector<std::uint8_t> plaintext{'H', 'e', 'l', 'l', 'o'};
  std::vector<std::uint8_t> aad{0xAA};
  EXPECT_THROW(crypto.encrypt(plaintext, aad, &logger), CryptoException);
}

TEST(AeadCryptoTest, PerCallDecryptFailureCallsLogger) {
  auto crypto = makeCrypto({0x01}, randomKey());

  std::vector<std::uint8_t> badCiphertext(1 + 12 + 16 + 1, 0x00);
  badCiphertext[0] = 0x01;

  StrictMock<MockAeadCryptoLogger> logger;
  EXPECT_CALL(
      logger,
      logDecryptFailure(
          Field(&DecryptFailureArgs::exceptionType, &typeid(CryptoException))))
      .Times(1);

  std::vector<std::uint8_t> aad;
  EXPECT_THROW(crypto->decrypt(badCiphertext, aad, &logger), CryptoException);
}

TEST(AeadCryptoTest, TwoArgOverloadUsesMemberLogger) {
  auto aead = algos::aead::aes256gcm::make(randomKey());
  std::vector<IAeadKeyStates::Key> keys;
  keys.emplace_back(std::vector<std::uint8_t>{0x01}, std::move(aead));
  auto keyStates =
      std::make_unique<AeadKeyStates>(std::move(keys), 0 /* currentKeyIndex */);

  auto memberLogger = std::make_unique<StrictMock<MockAeadCryptoLogger>>();
  auto* memberMock = memberLogger.get();
  AeadCrypto crypto(std::move(keyStates), std::move(memberLogger));

  EXPECT_CALL(*memberMock, logEncryptSuccess(_)).Times(1);
  EXPECT_CALL(*memberMock, logDecryptSuccess(_)).Times(1);

  std::vector<std::uint8_t> plaintext{'t', 'e', 's', 't'};
  std::vector<std::uint8_t> aad;
  auto ciphertext = crypto.encrypt(plaintext, aad);
  auto decrypted = crypto.decrypt(ciphertext, aad);
  EXPECT_EQ(decrypted, plaintext);
}

} // namespace
} // namespace cryptz
