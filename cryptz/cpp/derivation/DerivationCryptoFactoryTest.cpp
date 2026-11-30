// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/derivation/DerivationCryptoFactory.h"

#include <gtest/gtest.h>
#include <openssl/rand.h>
#include <cstdint>
#include <memory>
#include <string_view>
#include <vector>

#include "xsec_crypto/cryptz/cpp/derivation/DerivationConstants.h"
#include "xsec_crypto/cryptz/cpp/logging/NoOpDerivationCryptoLogger.h"
#include "xsec_crypto/cryptz/cpp/memory/SecureBytes.h"
#include "xsec_crypto/cryptz/cpp/structs/Keyset.h"

namespace cryptz {
namespace {

std::vector<std::uint8_t> randomBytes(std::size_t n) {
  std::vector<std::uint8_t> buf(n);
  RAND_bytes(buf.data(), static_cast<int>(n));
  return buf;
}

class FakeKeysetLoader : public IDerivationKeysetLoader {
 public:
  explicit FakeKeysetLoader(std::string algorithm)
      : algorithm_{std::move(algorithm)} {}

  std::unique_ptr<Keyset> load(std::string_view /*identifier*/) override {
    auto keyset = std::make_unique<Keyset>();
    keyset->keys.push_back(
        Key{
            .algorithm = algorithm_,
            .keyBytes = memory::secureBytesFromInsecure(randomBytes(32)),
            .prefix = {0x01},
        });
    keyset->primaryIndex = 0;
    return keyset;
  }

 private:
  std::string algorithm_;
};

TEST(
    DerivationCryptoFactoryTest,
    AeadAlgoDeriveAeadSucceedsAndDeriveMacThrows) {
  auto factory = DerivationCryptoFactory(
      std::make_unique<FakeKeysetLoader>(std::string{kHkdfSha256Aes256Gcm}));
  std::vector<std::uint8_t> info = {0x01, 0x02, 0x03};

  // Without logger
  auto crypto = factory.make("TEST_PROJECT");
  auto aeadCrypto = crypto->deriveAeadCrypto(info);
  ASSERT_NE(aeadCrypto, nullptr);
  EXPECT_THROW(crypto->deriveMacCrypto(info), std::runtime_error);

  // With logger
  auto cryptoWithLogger = factory.make(
      "TEST_PROJECT", std::make_unique<NoOpDerivationCryptoLogger>());
  auto aeadCryptoWithLogger = cryptoWithLogger->deriveAeadCrypto(info);
  ASSERT_NE(aeadCryptoWithLogger, nullptr);
  EXPECT_THROW(cryptoWithLogger->deriveMacCrypto(info), std::runtime_error);
}

TEST(DerivationCryptoFactoryTest, MacAlgoDeriveMacSucceedsAndDeriveAeadThrows) {
  auto factory = DerivationCryptoFactory(
      std::make_unique<FakeKeysetLoader>(std::string{kHkdfSha256HmacSha256}));
  std::vector<std::uint8_t> info = {0x01, 0x02, 0x03};

  // Without logger
  auto crypto = factory.make("TEST_PROJECT");
  auto macCrypto = crypto->deriveMacCrypto(info);
  ASSERT_NE(macCrypto, nullptr);
  EXPECT_THROW(crypto->deriveAeadCrypto(info), std::runtime_error);

  // With logger
  auto cryptoWithLogger = factory.make(
      "TEST_PROJECT", std::make_unique<NoOpDerivationCryptoLogger>());
  auto macCryptoWithLogger = cryptoWithLogger->deriveMacCrypto(info);
  ASSERT_NE(macCryptoWithLogger, nullptr);
  EXPECT_THROW(cryptoWithLogger->deriveAeadCrypto(info), std::runtime_error);
}

TEST(DerivationCryptoFactoryTest, UnsupportedAlgorithmThrows) {
  auto factory = DerivationCryptoFactory(
      std::make_unique<FakeKeysetLoader>("unsupported_algo"));

  // Without logger
  EXPECT_THROW(factory.make("TEST_PROJECT"), std::runtime_error);

  // With logger
  EXPECT_THROW(
      factory.make(
          "TEST_PROJECT", std::make_unique<NoOpDerivationCryptoLogger>()),
      std::runtime_error);
}

TEST(DerivationCryptoFactoryTest, NullLoaderMakeByIdentifierThrows) {
  EXPECT_THROW(DerivationCryptoFactory(nullptr), std::invalid_argument);
}

TEST(DerivationCryptoFactoryTest, MakeFromKeysetAeadAlgoSucceeds) {
  auto keyset = std::make_unique<Keyset>();
  keyset->keys.push_back(
      Key{
          .algorithm = std::string{kHkdfSha256Aes256Gcm},
          .keyBytes = memory::secureBytesFromInsecure(randomBytes(32)),
          .prefix = {0x01},
      });
  keyset->primaryIndex = 0;

  auto factory = DerivationCryptoFactory(
      std::make_unique<FakeKeysetLoader>(std::string{kHkdfSha256Aes256Gcm}));
  auto crypto = factory.make(
      std::move(keyset), std::make_unique<NoOpDerivationCryptoLogger>());
  ASSERT_NE(crypto, nullptr);

  std::vector<std::uint8_t> info = {0x01, 0x02, 0x03};
  auto aeadCrypto = crypto->deriveAeadCrypto(info);
  ASSERT_NE(aeadCrypto, nullptr);
}

TEST(DerivationCryptoFactoryTest, MakeFromNullKeysetThrows) {
  auto factory = DerivationCryptoFactory(
      std::make_unique<FakeKeysetLoader>(std::string{kHkdfSha256Aes256Gcm}));
  std::unique_ptr<Keyset> nullKeyset;
  EXPECT_THROW(
      factory.make(
          std::move(nullKeyset),
          std::make_unique<NoOpDerivationCryptoLogger>()),
      std::runtime_error);
}

TEST(DerivationCryptoFactoryTest, MakeFromKeysetNullLoggerUsesNoOp) {
  auto keyset = std::make_unique<Keyset>();
  keyset->keys.push_back(
      Key{
          .algorithm = std::string{kHkdfSha256Aes256Gcm},
          .keyBytes = memory::secureBytesFromInsecure(randomBytes(32)),
          .prefix = {0x01},
      });
  keyset->primaryIndex = 0;

  auto factory = DerivationCryptoFactory(
      std::make_unique<FakeKeysetLoader>(std::string{kHkdfSha256Aes256Gcm}));
  auto crypto = factory.make(std::move(keyset), nullptr);
  ASSERT_NE(crypto, nullptr);

  std::vector<std::uint8_t> info = {0x01, 0x02, 0x03};
  auto aeadCrypto = crypto->deriveAeadCrypto(info);
  ASSERT_NE(aeadCrypto, nullptr);
}

} // namespace
} // namespace cryptz
