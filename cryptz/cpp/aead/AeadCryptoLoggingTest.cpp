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
#include <string>
#include <vector>

#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <openssl/rand.h>

#include "xsec_crypto/cryptz/cpp/aead/AeadKeyStates.h"
#include "xsec_crypto/cryptz/cpp/algos/aead/Aead.h"
#include "xsec_crypto/cryptz/cpp/algos/aead/aes256gcm/Aes256Gcm.h"
#include "xsec_crypto/cryptz/cpp/common/CryptoException.h"
#include "xsec_crypto/cryptz/cpp/logging/IAeadCryptoLogger.h"
#include "xsec_crypto/cryptz/cpp/logging/MockAeadCryptoLogger.h"

using namespace ::testing;

namespace cryptz {
namespace {

constexpr std::string_view kAlgo = "aes-256-gcm";

std::vector<std::uint8_t> randomKey() {
  std::vector<std::uint8_t> key(32);
  RAND_bytes(key.data(), static_cast<int>(key.size()));
  return key;
}

// Helper: builds AeadCrypto with a mock logger.
// Returns both the crypto and a raw pointer to the mock for setting
// expectations (the unique_ptr is moved into AeadCrypto).
struct CryptoWithMock {
  std::unique_ptr<AeadCrypto> crypto;
  MockAeadCryptoLogger* mock;
};

CryptoWithMock makeCryptoWithLogger(
    std::vector<std::uint8_t> header,
    std::vector<std::uint8_t> key) {
  auto aead = algos::aead::aes256gcm::make(key);
  std::vector<IAeadKeyStates::Key> keys;
  keys.push_back(
      IAeadKeyStates::Key{
          .header = std::move(header),
          .aead = std::move(aead),
          .algo = std::string(kAlgo),
      });
  auto keyStates =
      std::make_unique<AeadKeyStates>(std::move(keys), 0 /* currentKeyIndex */);

  auto logger = std::make_unique<StrictMock<MockAeadCryptoLogger>>();
  auto* mockPtr = logger.get();
  auto crypto =
      std::make_unique<AeadCrypto>(std::move(keyStates), std::move(logger));
  return {std::move(crypto), mockPtr};
}

// AES-256-GCM constants used to compute expected ciphertext sizes.
constexpr std::size_t kNonce = 12;
constexpr std::size_t kTag = 16;

TEST(AeadCryptoLoggingTest, encryptCallsLogEncryptSuccess) {
  std::vector<std::uint8_t> header{0x01, 0x02};
  auto [crypto, mock] = makeCryptoWithLogger(header, randomKey());

  // ciphertext = header(2) + nonce(12) + plaintext(5) + tag(16) = 35
  EXPECT_CALL(
      *mock,
      logEncryptSuccess(AllOf(
          ResultOf(
              [&header](const EncryptSuccessArgs& a) {
                return std::equal(
                    a.header.begin(),
                    a.header.end(),
                    header.begin(),
                    header.end());
              },
              true),
          Field(&EncryptSuccessArgs::algo, std::string(kAlgo)),
          Field(&EncryptSuccessArgs::plaintextSize, 5u),
          Field(&EncryptSuccessArgs::ciphertextSize, 2 + kNonce + 5 + kTag),
          Field(&EncryptSuccessArgs::durationUsec, Ge(0)))))
      .Times(1);

  std::vector<std::uint8_t> plaintext{'H', 'e', 'l', 'l', 'o'};
  std::vector<std::uint8_t> aad{0xAA};
  crypto->encrypt(plaintext, aad);
}

TEST(AeadCryptoLoggingTest, decryptCallsLogDecryptSuccess) {
  std::vector<std::uint8_t> header{0x01};
  auto [crypto, mock] = makeCryptoWithLogger(header, randomKey());

  EXPECT_CALL(*mock, logEncryptSuccess(_)).Times(1);

  // ciphertext from encrypt = header(1) + nonce(12) + plaintext(5) + tag(16)
  std::size_t expectedCiphertextSize = 1 + kNonce + 5 + kTag;
  EXPECT_CALL(
      *mock,
      logDecryptSuccess(AllOf(
          ResultOf(
              [&header](const DecryptSuccessArgs& a) {
                return std::equal(
                    a.header.begin(),
                    a.header.end(),
                    header.begin(),
                    header.end());
              },
              true),
          Field(&DecryptSuccessArgs::algo, std::string(kAlgo)),
          Field(&DecryptSuccessArgs::ciphertextSize, expectedCiphertextSize),
          Field(&DecryptSuccessArgs::plaintextSize, 5u),
          Field(&DecryptSuccessArgs::durationUsec, Ge(0)))))
      .Times(1);

  std::vector<std::uint8_t> plaintext{'H', 'e', 'l', 'l', 'o'};
  std::vector<std::uint8_t> aad;
  auto ciphertext = crypto->encrypt(plaintext, aad);
  crypto->decrypt(ciphertext, aad);
}

TEST(AeadCryptoLoggingTest, decryptCallsLogDecryptFailure) {
  std::vector<std::uint8_t> header{0x01};
  auto [crypto, mock] = makeCryptoWithLogger(header, randomKey());

  // Garbage ciphertext with correct header prefix, and big enough for
  // nonce (12) + tag (16) to pass size checks.
  std::vector<std::uint8_t> badCiphertext(1 + 12 + 16 + 1, 0x00);
  badCiphertext[0] = 0x01; // matching header

  EXPECT_CALL(
      *mock,
      logDecryptFailure(AllOf(
          ResultOf(
              [](const DecryptFailureArgs& args) { return args.header.size(); },
              1u),
          Field(&DecryptFailureArgs::ciphertextSize, badCiphertext.size()),
          Field(&DecryptFailureArgs::exceptionType, &typeid(CryptoException)),
          Field(&DecryptFailureArgs::durationUsec, Ge(0)))))
      .Times(1);

  std::vector<std::uint8_t> aad;
  EXPECT_THROW(crypto->decrypt(badCiphertext, aad), CryptoException);
}

TEST(AeadCryptoLoggingTest, encryptStringCallsLogSuccess) {
  std::vector<std::uint8_t> header{0x01};
  auto [crypto, mock] = makeCryptoWithLogger(header, randomKey());

  // ciphertext = header(1) + nonce(12) + plaintext(5) + tag(16) = 34
  std::size_t expectedCiphertextSize = 1 + kNonce + 5 + kTag;
  EXPECT_CALL(
      *mock,
      logEncryptSuccess(AllOf(
          ResultOf(
              [&header](const EncryptSuccessArgs& a) {
                return std::equal(
                    a.header.begin(),
                    a.header.end(),
                    header.begin(),
                    header.end());
              },
              true),
          Field(&EncryptSuccessArgs::algo, std::string(kAlgo)),
          Field(&EncryptSuccessArgs::plaintextSize, 5u),
          Field(&EncryptSuccessArgs::ciphertextSize, expectedCiphertextSize),
          Field(&EncryptSuccessArgs::durationUsec, Ge(0)))))
      .Times(1);

  crypto->encrypt("hello", "aad");
}

TEST(AeadCryptoLoggingTest, decryptStringCallsLogSuccess) {
  std::vector<std::uint8_t> header{0x01};
  auto [crypto, mock] = makeCryptoWithLogger(header, randomKey());

  EXPECT_CALL(*mock, logEncryptSuccess(_)).Times(1);

  std::size_t expectedCiphertextSize = 1 + kNonce + 5 + kTag;
  EXPECT_CALL(
      *mock,
      logDecryptSuccess(AllOf(
          ResultOf(
              [&header](const DecryptSuccessArgs& a) {
                return std::equal(
                    a.header.begin(),
                    a.header.end(),
                    header.begin(),
                    header.end());
              },
              true),
          Field(&DecryptSuccessArgs::algo, std::string(kAlgo)),
          Field(&DecryptSuccessArgs::ciphertextSize, expectedCiphertextSize),
          Field(&DecryptSuccessArgs::plaintextSize, 5u),
          Field(&DecryptSuccessArgs::durationUsec, Ge(0)))))
      .Times(1);

  auto ct = crypto->encrypt("hello", "aad");
  crypto->decrypt(ct, "aad");
}

TEST(AeadCryptoLoggingTest, decryptStringCallsLogFailure) {
  std::vector<std::uint8_t> header{0x01};
  auto [crypto, mock] = makeCryptoWithLogger(header, randomKey());

  // Garbage ciphertext string with correct header prefix, big enough for
  // nonce (12) + tag (16) to pass size checks.
  std::string badCiphertext(1 + kNonce + kTag + 1, '\0');
  badCiphertext[0] = 0x01; // matching header

  EXPECT_CALL(
      *mock,
      logDecryptFailure(AllOf(
          ResultOf(
              [&header](const DecryptFailureArgs& a) {
                return std::equal(
                    a.header.begin(),
                    a.header.end(),
                    header.begin(),
                    header.end());
              },
              true),
          Field(&DecryptFailureArgs::algo, std::string(kAlgo)),
          Field(&DecryptFailureArgs::ciphertextSize, badCiphertext.size()),
          Field(&DecryptFailureArgs::exceptionType, &typeid(CryptoException)),
          Field(&DecryptFailureArgs::durationUsec, Ge(0)))))
      .Times(1);

  EXPECT_THROW(crypto->decrypt(badCiphertext, "aad"), CryptoException);
}

// Stub Aead that always fails on encrypt and decrypt, used to trigger
// encryption failure.
class FailingAead : public algos::aead::Aead {
 public:
  [[nodiscard]] bool encrypt(
      std::span<const std::uint8_t> /*nonce*/,
      std::span<const std::uint8_t> /*aad*/,
      std::span<const std::uint8_t> /*plaintext*/,
      std::span<std::uint8_t> /*ciphertext*/,
      std::span<std::uint8_t> /*tag*/) const noexcept override {
    return false;
  }

  [[nodiscard]] bool decrypt(
      std::span<const std::uint8_t> /*nonce*/,
      std::span<const std::uint8_t> /*aad*/,
      std::span<const std::uint8_t> /*ciphertext*/,
      std::span<const std::uint8_t> /*tag*/,
      std::span<std::uint8_t> /*plaintext*/) const noexcept override {
    return false;
  }

  [[nodiscard]] std::size_t nonceSize() const noexcept override {
    return 12;
  }
  [[nodiscard]] std::size_t tagSize() const noexcept override {
    return 16;
  }
};

TEST(AeadCryptoLoggingTest, encryptCallsLogEncryptFailure) {
  std::vector<std::uint8_t> header{0x01};
  std::vector<IAeadKeyStates::Key> keys;
  keys.push_back(
      IAeadKeyStates::Key{
          .header = header,
          .aead = std::make_unique<FailingAead>(),
          .algo = "failing-aead",
      });
  auto keyStates =
      std::make_unique<AeadKeyStates>(std::move(keys), 0 /* currentKeyIndex */);

  auto logger = std::make_unique<StrictMock<MockAeadCryptoLogger>>();
  auto* mock = logger.get();
  AeadCrypto crypto(std::move(keyStates), std::move(logger));

  EXPECT_CALL(
      *mock,
      logEncryptFailure(AllOf(
          ResultOf(
              [&header](const EncryptFailureArgs& a) {
                return std::equal(
                    a.header.begin(),
                    a.header.end(),
                    header.begin(),
                    header.end());
              },
              true),
          Field(&EncryptFailureArgs::algo, "failing-aead"),
          Field(&EncryptFailureArgs::plaintextSize, 5u),
          Field(&EncryptFailureArgs::exceptionType, &typeid(CryptoException)),
          Field(&EncryptFailureArgs::durationUsec, Ge(0)))))
      .Times(1);

  std::vector<std::uint8_t> plaintext{'H', 'e', 'l', 'l', 'o'};
  std::vector<std::uint8_t> aad{0xAA};
  EXPECT_THROW(crypto.encrypt(plaintext, aad), CryptoException);
}

TEST(AeadCryptoLoggingTest, decryptFailureWithMultipleMatchingHeaders) {
  std::vector<std::uint8_t> header{0x01};
  std::vector<IAeadKeyStates::Key> keys;
  keys.emplace_back(header, algos::aead::aes256gcm::make(randomKey()));
  keys.emplace_back(header, algos::aead::aes256gcm::make(randomKey()));
  auto keyStates =
      std::make_unique<AeadKeyStates>(std::move(keys), 0 /* currentKeyIndex */);

  auto logger = std::make_unique<StrictMock<MockAeadCryptoLogger>>();
  auto* mock = logger.get();
  AeadCrypto crypto(std::move(keyStates), std::move(logger));

  // Garbage ciphertext with correct header prefix, big enough for nonce + tag.
  // Both keys match this header, so the logged header should be empty.
  std::vector<std::uint8_t> badCiphertext(1 + kNonce + kTag + 1, 0x00);
  badCiphertext[0] = 0x01; // matching header

  EXPECT_CALL(
      *mock,
      logDecryptFailure(AllOf(
          ResultOf(
              [](const DecryptFailureArgs& a) { return a.header.empty(); },
              true),
          Field(&DecryptFailureArgs::algo, ""),
          Field(&DecryptFailureArgs::ciphertextSize, badCiphertext.size()),
          Field(&DecryptFailureArgs::exceptionType, &typeid(CryptoException)),
          Field(&DecryptFailureArgs::durationUsec, Ge(0)))))
      .Times(1);

  std::vector<std::uint8_t> aad;
  EXPECT_THROW(crypto.decrypt(badCiphertext, aad), CryptoException);
}

} // namespace
} // namespace cryptz
