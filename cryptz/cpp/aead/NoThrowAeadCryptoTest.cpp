// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/aead/AeadCrypto.h"

#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <type_traits>
#include <vector>

#include <openssl/rand.h>

#include <gtest/gtest.h>

#include "xsec_crypto/cryptz/cpp/aead/AeadKeyStates.h"
#include "xsec_crypto/cryptz/cpp/algos/aead/Aead.h"
#include "xsec_crypto/cryptz/cpp/algos/aead/aes256gcm/Aes256Gcm.h"
#include "xsec_crypto/cryptz/cpp/common/CryptoError.h"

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

// The whole point of the *NoThrow API is to never throw — assert it at compile
// time.
static_assert(noexcept(std::declval<const AeadCrypto&>().encryptNoThrow(
    std::span<const std::uint8_t>{},
    std::span<const std::uint8_t>{})));
static_assert(noexcept(std::declval<const AeadCrypto&>().decryptNoThrow(
    std::span<const std::uint8_t>{},
    std::span<const std::uint8_t>{})));

TEST(NoThrowAeadCryptoTest, EncryptDecryptRoundTrip) {
  auto crypto = makeCrypto({0x01, 0x02}, randomKey());

  std::vector<std::uint8_t> plaintext{'H', 'e', 'l', 'l', 'o'};
  std::vector<std::uint8_t> aad{0xAA, 0xBB};

  auto encrypted = crypto->encryptNoThrow(plaintext, aad);
  ASSERT_TRUE(encrypted.hasValue());

  auto decrypted = crypto->decryptNoThrow(encrypted.value(), aad);
  ASSERT_TRUE(decrypted.hasValue());
  EXPECT_EQ(decrypted.value(), plaintext);
}

TEST(NoThrowAeadCryptoTest, EncryptDecryptStringRoundTrip) {
  auto crypto = makeCrypto({0x01}, randomKey());

  auto encrypted = crypto->encryptNoThrow("Hello, World!", "aad");
  ASSERT_TRUE(encrypted.hasValue());

  auto decrypted = crypto->decryptNoThrow(encrypted.value(), "aad");
  ASSERT_TRUE(decrypted.hasValue());
  EXPECT_EQ(decrypted.value(), "Hello, World!");
}

TEST(NoThrowAeadCryptoTest, EncryptDecryptEmptyPlaintext) {
  auto crypto = makeCrypto({0x01}, randomKey());

  std::vector<std::uint8_t> plaintext;
  std::vector<std::uint8_t> aad;

  auto encrypted = crypto->encryptNoThrow(plaintext, aad);
  ASSERT_TRUE(encrypted.hasValue());

  auto decrypted = crypto->decryptNoThrow(encrypted.value(), aad);
  ASSERT_TRUE(decrypted.hasValue());
  EXPECT_EQ(decrypted.value(), plaintext);
}

TEST(NoThrowAeadCryptoTest, DecryptWithWrongAadFails) {
  auto crypto = makeCrypto({0x01}, randomKey());

  std::vector<std::uint8_t> plaintext{'d', 'a', 't', 'a'};
  std::vector<std::uint8_t> aad{0x01};
  std::vector<std::uint8_t> wrongAad{0x02};

  auto encrypted = crypto->encryptNoThrow(plaintext, aad);
  ASSERT_TRUE(encrypted.hasValue());

  auto decrypted = crypto->decryptNoThrow(encrypted.value(), wrongAad);
  EXPECT_FALSE(decrypted.hasValue());
  EXPECT_EQ(decrypted.error(), CryptoError::DecryptionFailed);
}

TEST(NoThrowAeadCryptoTest, DecryptWithNoMatchingHeaderReturnsMissingKey) {
  auto crypto = makeCrypto({0x01}, randomKey());

  std::vector<std::uint8_t> plaintext{'d', 'a', 't', 'a'};
  std::vector<std::uint8_t> aad;

  auto encrypted = crypto->encryptNoThrow(plaintext, aad);
  ASSERT_TRUE(encrypted.hasValue());

  // Mutate the header so it no longer matches any key.
  auto ciphertext = encrypted.value();
  ciphertext[0] = 0xFF;

  auto decrypted = crypto->decryptNoThrow(ciphertext, aad);
  EXPECT_FALSE(decrypted.hasValue());
  EXPECT_EQ(decrypted.error(), CryptoError::MissingKey);
}

// Stub Aead that always fails, used to trigger encryption failure.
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

TEST(NoThrowAeadCryptoTest, EncryptFailureReturnsEncryptionFailed) {
  std::vector<std::uint8_t> header{0x01};
  std::vector<IAeadKeyStates::Key> keys;
  keys.emplace_back(header, std::make_unique<FailingAead>());
  auto keyStates =
      std::make_unique<AeadKeyStates>(std::move(keys), 0 /* currentKeyIndex */);
  AeadCrypto crypto(std::move(keyStates));

  std::vector<std::uint8_t> plaintext{'H', 'e', 'l', 'l', 'o'};
  std::vector<std::uint8_t> aad{0xAA};

  auto encrypted = crypto.encryptNoThrow(plaintext, aad);
  EXPECT_FALSE(encrypted.hasValue());
  EXPECT_EQ(encrypted.error(), CryptoError::EncryptionFailed);
}

// A ciphertext produced by the non-throwing API must be decryptable by the
// throwing API and vice versa — they share one implementation.
TEST(NoThrowAeadCryptoTest, InteropWithThrowingApi) {
  auto crypto = makeCrypto({0x07}, randomKey());

  std::vector<std::uint8_t> plaintext{'m', 'i', 'x'};
  std::vector<std::uint8_t> aad{0x09};

  auto encrypted = crypto->encryptNoThrow(plaintext, aad);
  ASSERT_TRUE(encrypted.hasValue());
  EXPECT_EQ(crypto->decrypt(encrypted.value(), aad), plaintext);

  auto throwCiphertext = crypto->encrypt(plaintext, aad);
  auto decrypted = crypto->decryptNoThrow(throwCiphertext, aad);
  ASSERT_TRUE(decrypted.hasValue());
  EXPECT_EQ(decrypted.value(), plaintext);
}

} // namespace
} // namespace cryptz
