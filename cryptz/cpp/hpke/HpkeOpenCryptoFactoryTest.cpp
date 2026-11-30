// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/hpke/HpkeOpenCryptoFactory.h"

#include <cstdint>
#include <memory>
#include <string_view>
#include <vector>

#include <openssl/evp.h>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "xsec_crypto/cryptz/cpp/algos/hpke/hpke-x25519-sha256-aes128gcm/HpkeSealX25519Sha256Aes128Gcm.h"
#include "xsec_crypto/cryptz/cpp/common/IKeysetLoader.h"
#include "xsec_crypto/cryptz/cpp/hpke/HpkeSealCrypto.h"
#include "xsec_crypto/cryptz/cpp/hpke/HpkeSealKeyStates.h"
#include "xsec_crypto/cryptz/cpp/logging/MockHpkeOpenCryptoLogger.h"
#include "xsec_crypto/cryptz/cpp/memory/SecureBytes.h"
#include "xsec_crypto/cryptz/cpp/structs/Keyset.h"

using namespace ::testing;

namespace cryptz {
namespace {

constexpr std::size_t kKeyLen = 32;
constexpr std::string_view kAlgorithm = "x25519-sha256-aes128gcm";

struct Keypair {
  std::vector<std::uint8_t> sk;
  std::vector<std::uint8_t> pk;
};

Keypair generateX25519Keypair() {
  auto ctxDeleter = [](EVP_PKEY_CTX* c) { EVP_PKEY_CTX_free(c); };
  std::unique_ptr<EVP_PKEY_CTX, decltype(ctxDeleter)> ctx(
      EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr), ctxDeleter);
  EVP_PKEY_keygen_init(ctx.get());

  EVP_PKEY* rawKey = nullptr;
  EVP_PKEY_keygen(ctx.get(), &rawKey);

  auto keyDeleter = [](EVP_PKEY* k) { EVP_PKEY_free(k); };
  std::unique_ptr<EVP_PKEY, decltype(keyDeleter)> key(rawKey, keyDeleter);

  Keypair kp;
  kp.sk.resize(kKeyLen);
  kp.pk.resize(kKeyLen);
  std::size_t skLen = kKeyLen;
  std::size_t pkLen = kKeyLen;
  EVP_PKEY_get_raw_private_key(key.get(), kp.sk.data(), &skLen);
  EVP_PKEY_get_raw_public_key(key.get(), kp.pk.data(), &pkLen);
  return kp;
}

std::unique_ptr<Keyset> makeKeyset(
    const std::vector<std::uint8_t>& keyBytes,
    std::string algorithm,
    std::vector<std::uint8_t> prefix) {
  Key key{
      .algorithm = std::move(algorithm),
      .keyBytes = memory::SecureBytes(keyBytes.begin(), keyBytes.end()),
      .prefix = std::move(prefix),
  };
  std::vector<Key> keys;
  keys.push_back(std::move(key));
  return std::make_unique<Keyset>(Keyset{std::move(keys), 0});
}

std::unique_ptr<HpkeSealCrypto> makeSealCrypto(
    std::vector<std::uint8_t> header,
    const std::vector<std::uint8_t>& pk) {
  auto seal = algos::hpke::x25519sha256aes128gcm::makeSeal(pk);
  std::vector<IHpkeSealKeyStates::Key> keys;
  keys.emplace_back(std::move(header), std::move(seal));
  auto keyStates = std::make_unique<HpkeSealKeyStates>(
      std::move(keys), 0 /* currentKeyIndex */);
  return std::make_unique<HpkeSealCrypto>(std::move(keyStates));
}

class MockKeysetLoader : public IKeysetLoader {
 public:
  MOCK_METHOD(std::unique_ptr<Keyset>, load, (std::string_view), (override));
};

TEST(HpkeOpenCryptoFactoryTest, SealOpenRoundTrip) {
  auto kp = generateX25519Keypair();
  std::vector<std::uint8_t> header{0x01, 0x02};

  // Seal with the public key.
  auto sealer = makeSealCrypto(header, kp.pk);
  std::string plaintext = "hello world";
  std::string info = "info";
  std::string aad = "aad";
  auto ciphertext = sealer->seal(plaintext, info, aad);

  // Open with factory-constructed opener from private key.
  auto mockLoader = std::make_unique<StrictMock<MockKeysetLoader>>();
  auto* loaderPtr = mockLoader.get();

  EXPECT_CALL(*loaderPtr, load(_)).WillOnce([&](std::string_view) {
    return makeKeyset(kp.sk, std::string(kAlgorithm), {0x01, 0x02});
  });

  HpkeOpenCryptoFactory factory(std::move(mockLoader));
  auto openCrypto = factory.make("TEST_PROJECT");

  auto decrypted = openCrypto->open(ciphertext, info, aad);
  EXPECT_EQ(decrypted, plaintext);
}

TEST(HpkeOpenCryptoFactoryTest, LoaderCalledWithCorrectIdentifier) {
  auto mockLoader = std::make_unique<StrictMock<MockKeysetLoader>>();
  auto* loaderPtr = mockLoader.get();

  auto kp = generateX25519Keypair();

  EXPECT_CALL(*loaderPtr, load(std::string_view("MY_PROJECT")))
      .WillOnce([&](std::string_view) {
        return makeKeyset(kp.sk, std::string(kAlgorithm), {0x01});
      });

  HpkeOpenCryptoFactory factory(std::move(mockLoader));
  factory.make("MY_PROJECT");
}

TEST(HpkeOpenCryptoFactoryTest, MultipleIndependentProjects) {
  auto kpA = generateX25519Keypair();
  auto kpB = generateX25519Keypair();

  // Seal with key A.
  auto sealer = makeSealCrypto({0x01}, kpA.pk);
  std::string plaintext = "test data";
  auto ciphertext = sealer->seal(plaintext, "" /* info */, "" /* aad */);

  // Open factory with key B — should fail.
  auto mockLoader = std::make_unique<StrictMock<MockKeysetLoader>>();
  auto* loaderPtr = mockLoader.get();

  EXPECT_CALL(*loaderPtr, load(_)).WillOnce([&](std::string_view) {
    return makeKeyset(kpB.sk, std::string(kAlgorithm), {0x01});
  });

  HpkeOpenCryptoFactory factory(std::move(mockLoader));
  auto openCrypto = factory.make("PROJECT_B");

  EXPECT_THROW(
      openCrypto->open(ciphertext, "" /* info */, "" /* aad */),
      std::runtime_error);
}

TEST(HpkeOpenCryptoFactoryTest, UnsupportedAlgorithmThrows) {
  auto mockLoader = std::make_unique<StrictMock<MockKeysetLoader>>();
  auto* loaderPtr = mockLoader.get();

  EXPECT_CALL(*loaderPtr, load(_)).WillOnce([](std::string_view) {
    return makeKeyset(std::vector<std::uint8_t>(32, 0x01), "unknown", {0x01});
  });

  HpkeOpenCryptoFactory factory(std::move(mockLoader));
  EXPECT_THROW(factory.make("TEST_PROJECT"), std::runtime_error);
}

TEST(HpkeOpenCryptoFactoryTest, MakeWithLoggerPassesLoggerToOpenCrypto) {
  // sanity check that the logger gets passed thru to the HpkeOpenCrypto object
  auto kp = generateX25519Keypair();
  std::vector<std::uint8_t> header{0x01, 0x02};

  // Seal with the public key.
  auto sealer = makeSealCrypto(header, kp.pk);
  std::string plaintext = "hello world";
  std::string info = "info";
  std::string aad = "aad";
  auto ciphertext = sealer->seal(plaintext, info, aad);

  // Open with factory-constructed opener, passing a mock logger.
  auto mockLoader = std::make_unique<StrictMock<MockKeysetLoader>>();
  auto* loaderPtr = mockLoader.get();

  EXPECT_CALL(*loaderPtr, load(_)).WillOnce([&](std::string_view) {
    return makeKeyset(kp.sk, std::string(kAlgorithm), {0x01, 0x02});
  });

  auto mockLogger = std::make_unique<StrictMock<MockHpkeOpenCryptoLogger>>();
  auto* loggerPtr = mockLogger.get();

  HpkeOpenCryptoFactory factory(std::move(mockLoader));
  auto openCrypto = factory.make("TEST_PROJECT", std::move(mockLogger));

  EXPECT_CALL(*loggerPtr, logOpenSuccess(_)).Times(1);

  auto decrypted = openCrypto->open(ciphertext, info, aad);
  EXPECT_EQ(decrypted, plaintext);
}

} // namespace
} // namespace cryptz
