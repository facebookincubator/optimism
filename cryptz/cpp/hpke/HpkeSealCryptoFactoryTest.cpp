// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/hpke/HpkeSealCryptoFactory.h"

#include <cstdint>
#include <memory>
#include <string_view>
#include <vector>

#include <openssl/evp.h>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "xsec_crypto/cryptz/cpp/algos/hpke/hpke-x25519-sha256-aes128gcm/HpkeOpenX25519Sha256Aes128Gcm.h"
#include "xsec_crypto/cryptz/cpp/common/IKeysetLoader.h"
#include "xsec_crypto/cryptz/cpp/hpke/HpkeOpenCrypto.h"
#include "xsec_crypto/cryptz/cpp/hpke/HpkeOpenKeyStates.h"
#include "xsec_crypto/cryptz/cpp/logging/MockHpkeSealCryptoLogger.h"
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

class MockKeysetLoader : public IKeysetLoader {
 public:
  MOCK_METHOD(std::unique_ptr<Keyset>, load, (std::string_view), (override));
};

TEST(HpkeSealCryptoFactoryTest, SealOpenRoundTrip) {
  auto mockLoader = std::make_unique<StrictMock<MockKeysetLoader>>();
  auto* loaderPtr = mockLoader.get();

  auto kp = generateX25519Keypair();

  EXPECT_CALL(*loaderPtr, load(_)).WillOnce([&](std::string_view) {
    return makeKeyset(kp.pk, std::string(kAlgorithm), {0x01, 0x02});
  });

  HpkeSealCryptoFactory factory(std::move(mockLoader));
  auto sealCrypto = factory.make("TEST_PROJECT");

  std::string plaintext = "hello world";
  std::string info = "info";
  std::string aad = "aad";
  auto ciphertext = sealCrypto->seal(plaintext, info, aad);

  // Build an opener from the private key to verify round-trip.
  auto hpkeOpen = algos::hpke::x25519sha256aes128gcm::makeOpen(kp.sk);
  std::vector<IHpkeOpenKeyStates::Key> openKeys;
  openKeys.emplace_back(
      std::vector<std::uint8_t>{0x01, 0x02}, std::move(hpkeOpen));
  auto openKeyStates = std::make_unique<HpkeOpenKeyStates>(std::move(openKeys));
  auto openCrypto = std::make_unique<HpkeOpenCrypto>(std::move(openKeyStates));

  auto decrypted = openCrypto->open(ciphertext, info, aad);
  EXPECT_EQ(decrypted, plaintext);
}

TEST(HpkeSealCryptoFactoryTest, LoaderCalledWithCorrectIdentifier) {
  auto mockLoader = std::make_unique<StrictMock<MockKeysetLoader>>();
  auto* loaderPtr = mockLoader.get();

  auto kp = generateX25519Keypair();

  EXPECT_CALL(*loaderPtr, load(std::string_view("MY_PROJECT")))
      .WillOnce([&](std::string_view) {
        return makeKeyset(kp.pk, std::string(kAlgorithm), {0x01});
      });

  HpkeSealCryptoFactory factory(std::move(mockLoader));
  factory.make("MY_PROJECT");
}

TEST(HpkeSealCryptoFactoryTest, MultipleIndependentProjects) {
  auto mockLoader = std::make_unique<StrictMock<MockKeysetLoader>>();
  auto* loaderPtr = mockLoader.get();

  auto kpA = generateX25519Keypair();
  auto kpB = generateX25519Keypair();

  EXPECT_CALL(*loaderPtr, load(std::string_view("PROJECT_A")))
      .WillOnce([&](std::string_view) {
        return makeKeyset(kpA.pk, std::string(kAlgorithm), {0x01});
      });

  EXPECT_CALL(*loaderPtr, load(std::string_view("PROJECT_B")))
      .WillOnce([&](std::string_view) {
        return makeKeyset(kpB.pk, std::string(kAlgorithm), {0x02});
      });

  HpkeSealCryptoFactory factory(std::move(mockLoader));
  auto cryptoA = factory.make("PROJECT_A");
  auto cryptoB = factory.make("PROJECT_B");

  ASSERT_NE(cryptoA, nullptr);
  ASSERT_NE(cryptoB, nullptr);

  // Seal with A's key, try to open with B's private key -- should fail.
  std::string plaintext = "test data";
  auto ciphertext = cryptoA->seal(plaintext, "" /* info */, "" /* aad */);

  auto hpkeOpenB = algos::hpke::x25519sha256aes128gcm::makeOpen(kpB.sk);
  std::vector<IHpkeOpenKeyStates::Key> openKeysB;
  openKeysB.emplace_back(std::vector<std::uint8_t>{0x02}, std::move(hpkeOpenB));
  auto openKeyStatesB =
      std::make_unique<HpkeOpenKeyStates>(std::move(openKeysB));
  auto openCryptoB =
      std::make_unique<HpkeOpenCrypto>(std::move(openKeyStatesB));

  EXPECT_THROW(
      openCryptoB->open(ciphertext, "" /* info */, "" /* aad */),
      std::runtime_error);
}

TEST(HpkeSealCryptoFactoryTest, UnsupportedAlgorithmThrows) {
  auto mockLoader = std::make_unique<StrictMock<MockKeysetLoader>>();
  auto* loaderPtr = mockLoader.get();

  EXPECT_CALL(*loaderPtr, load(_)).WillOnce([](std::string_view) {
    return makeKeyset(std::vector<std::uint8_t>(32, 0x01), "unknown", {0x01});
  });

  HpkeSealCryptoFactory factory(std::move(mockLoader));
  EXPECT_THROW(factory.make("TEST_PROJECT"), std::runtime_error);
}

TEST(HpkeSealCryptoFactoryTest, MakeWithLoggerPassesLoggerToSealCrypto) {
  // sanity check that the logger gets passed thru to the HpkeSealCrypto object
  auto mockLoader = std::make_unique<StrictMock<MockKeysetLoader>>();
  auto* loaderPtr = mockLoader.get();

  auto kp = generateX25519Keypair();

  EXPECT_CALL(*loaderPtr, load(_)).WillOnce([&](std::string_view) {
    return makeKeyset(kp.pk, std::string(kAlgorithm), {0x01, 0x02});
  });

  auto mockLogger = std::make_unique<StrictMock<MockHpkeSealCryptoLogger>>();
  auto* loggerPtr = mockLogger.get();

  HpkeSealCryptoFactory factory(std::move(mockLoader));
  auto sealCrypto = factory.make("TEST_PROJECT", std::move(mockLogger));

  EXPECT_CALL(*loggerPtr, logSealSuccess(_)).Times(1);

  std::string plaintext = "hello world";
  sealCrypto->seal(plaintext, "info", "aad");
}

} // namespace
} // namespace cryptz
