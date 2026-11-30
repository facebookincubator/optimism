// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/hpke/HpkeOpenCrypto.h"

#include <algorithm>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <gtest/gtest.h>

#include "xsec_crypto/cryptz/cpp/algos/hpke/hpke-x25519-sha256-aes128gcm/HpkeOpenX25519Sha256Aes128Gcm.h"
#include "xsec_crypto/cryptz/cpp/algos/hpke/hpke-x25519-sha256-aes128gcm/HpkeSealX25519Sha256Aes128Gcm.h"
#include "xsec_crypto/cryptz/cpp/common/CryptoException.h"
#include "xsec_crypto/cryptz/cpp/hpke/HpkeOpenKeyStates.h"
#include "xsec_crypto/cryptz/cpp/hpke/HpkeSealCrypto.h"
#include "xsec_crypto/cryptz/cpp/hpke/HpkeSealKeyStates.h"
#include "xsec_crypto/cryptz/cpp/utils/X25519TestHelpers.h"

namespace cryptz {
namespace {

using util::generateX25519Keypair;

std::unique_ptr<HpkeSealCrypto> makeSealCrypto(
    std::vector<std::uint8_t> header,
    std::span<const std::uint8_t> pk) {
  auto seal = algos::hpke::x25519sha256aes128gcm::makeSeal(pk);
  std::vector<IHpkeSealKeyStates::Key> keys;
  keys.emplace_back(std::move(header), std::move(seal));
  auto keyStates = std::make_unique<HpkeSealKeyStates>(std::move(keys), 0);
  return std::make_unique<HpkeSealCrypto>(std::move(keyStates));
}

std::vector<std::uint8_t> hexToBytes(std::string_view hex) {
  std::vector<std::uint8_t> bytes;
  bytes.reserve(hex.size() / 2);
  for (std::size_t i = 0; i < hex.size(); i += 2) {
    auto byte = static_cast<std::uint8_t>(
        std::stoi(std::string(hex.substr(i, 2)), nullptr, 16));
    bytes.push_back(byte);
  }
  return bytes;
}

std::unique_ptr<HpkeOpenCrypto> makeOpenCrypto(
    std::vector<std::uint8_t> header,
    std::span<const std::uint8_t> sk) {
  auto open = algos::hpke::x25519sha256aes128gcm::makeOpen(sk);
  std::vector<IHpkeOpenKeyStates::Key> keys;
  keys.emplace_back(std::move(header), std::move(open));
  auto keyStates = std::make_unique<HpkeOpenKeyStates>(std::move(keys));
  return std::make_unique<HpkeOpenCrypto>(std::move(keyStates));
}

TEST(HpkeOpenCryptoTest, RfcTestVector) {
  const auto skRm = hexToBytes(
      "4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8");
  const auto enc = hexToBytes(
      "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431");
  const auto info = hexToBytes("4f6465206f6e2061204772656369616e2055726e");
  const auto aad = hexToBytes("436f756e742d30");
  const auto expectedPlaintext =
      hexToBytes("4265617574792069732074727574682c20747275746820626561757479");
  const auto rawCiphertext = hexToBytes(
      "f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a");

  std::vector<std::uint8_t> header{0x01};
  auto opener = makeOpenCrypto(header, skRm);

  // Build the sealed message: [header][enc][ciphertext]
  std::vector<std::uint8_t> sealedMessage;
  sealedMessage.insert(sealedMessage.end(), header.begin(), header.end());
  sealedMessage.insert(sealedMessage.end(), enc.begin(), enc.end());
  sealedMessage.insert(
      sealedMessage.end(), rawCiphertext.begin(), rawCiphertext.end());

  auto decrypted = opener->open(sealedMessage, info, aad);
  EXPECT_EQ(decrypted, expectedPlaintext);
}

TEST(HpkeOpenCryptoTest, OpenWithWrongCiphertextFails) {
  auto kp = generateX25519Keypair();
  std::vector<std::uint8_t> header{0x01};

  auto sealer = makeSealCrypto(header, kp.pk);
  auto opener = makeOpenCrypto(header, kp.sk);

  std::vector<std::uint8_t> plaintext{'d', 'a', 't', 'a'};
  std::vector<std::uint8_t> info;
  std::vector<std::uint8_t> aad;

  auto ciphertext = sealer->seal(plaintext, info, aad);

  // Corrupt a byte in the ciphertext portion (after header + encapsulated key)
  ciphertext.back() ^= 0xFF;

  EXPECT_THROW(opener->open(ciphertext, info, aad), CryptoException);
}

TEST(HpkeOpenCryptoTest, OpenWithWrongInfoFails) {
  auto kp = generateX25519Keypair();
  std::vector<std::uint8_t> header{0x01};

  auto sealer = makeSealCrypto(header, kp.pk);
  auto opener = makeOpenCrypto(header, kp.sk);

  std::vector<std::uint8_t> plaintext{'d', 'a', 't', 'a'};
  std::vector<std::uint8_t> info{0x01};
  std::vector<std::uint8_t> wrongInfo{0x02};
  std::vector<std::uint8_t> aad;

  auto ciphertext = sealer->seal(plaintext, info, aad);

  EXPECT_THROW(opener->open(ciphertext, wrongInfo, aad), CryptoException);
}

TEST(HpkeOpenCryptoTest, OpenWithWrongAadFails) {
  auto kp = generateX25519Keypair();
  std::vector<std::uint8_t> header{0x01};

  auto sealer = makeSealCrypto(header, kp.pk);
  auto opener = makeOpenCrypto(header, kp.sk);

  std::vector<std::uint8_t> plaintext{'d', 'a', 't', 'a'};
  std::vector<std::uint8_t> info;
  std::vector<std::uint8_t> aad{0x01};
  std::vector<std::uint8_t> wrongAad{0x02};

  auto ciphertext = sealer->seal(plaintext, info, aad);

  EXPECT_THROW(opener->open(ciphertext, info, wrongAad), CryptoException);
}

TEST(HpkeOpenCryptoTest, OpenWithWrongKeypairFails) {
  auto kp1 = generateX25519Keypair();
  auto kp2 = generateX25519Keypair();
  std::vector<std::uint8_t> header{0x01};

  auto sealer = makeSealCrypto(header, kp1.pk);
  auto opener = makeOpenCrypto(header, kp2.sk);

  std::vector<std::uint8_t> plaintext{'d', 'a', 't', 'a'};
  std::vector<std::uint8_t> info;
  std::vector<std::uint8_t> aad;

  auto ciphertext = sealer->seal(plaintext, info, aad);

  EXPECT_THROW(opener->open(ciphertext, info, aad), CryptoException);
}

TEST(HpkeOpenCryptoTest, OpenWithNoMatchingHeaderFails) {
  auto kp = generateX25519Keypair();
  std::vector<std::uint8_t> header{0x01};

  auto sealer = makeSealCrypto(header, kp.pk);
  auto opener = makeOpenCrypto(header, kp.sk);

  std::vector<std::uint8_t> plaintext{'d', 'a', 't', 'a'};
  std::vector<std::uint8_t> info;
  std::vector<std::uint8_t> aad;

  auto ciphertext = sealer->seal(plaintext, info, aad);

  ciphertext[0] = 0xFF;

  EXPECT_THROW(opener->open(ciphertext, info, aad), CryptoException);
}

TEST(HpkeOpenCryptoTest, OpenWithTruncatedCiphertextFails) {
  auto kp = generateX25519Keypair();
  std::vector<std::uint8_t> header{0x01};

  auto sealer = makeSealCrypto(header, kp.pk);
  auto opener = makeOpenCrypto(header, kp.sk);

  std::vector<std::uint8_t> plaintext{'d', 'a', 't', 'a'};
  std::vector<std::uint8_t> info;
  std::vector<std::uint8_t> aad;

  auto ciphertext = sealer->seal(plaintext, info, aad);

  // Truncate to just header + a few bytes (less than header + enc + tag)
  ciphertext.resize(header.size() + 2);

  EXPECT_THROW(opener->open(ciphertext, info, aad), CryptoException);
}

TEST(HpkeOpenCryptoTest, OpenSelectsCorrectKeyByHeader) {
  auto kp1 = generateX25519Keypair();
  auto kp2 = generateX25519Keypair();

  std::vector<std::uint8_t> header1{0x01};
  std::vector<std::uint8_t> header2{0x02};

  auto sealer = makeSealCrypto(header1, kp1.pk);

  std::vector<std::uint8_t> plaintext{'t', 'e', 's', 't'};
  std::vector<std::uint8_t> info;
  std::vector<std::uint8_t> aad;
  auto ciphertext = sealer->seal(plaintext, info, aad);

  std::vector<IHpkeOpenKeyStates::Key> keys;
  keys.emplace_back(
      header2, algos::hpke::x25519sha256aes128gcm::makeOpen(kp2.sk));
  keys.emplace_back(
      header1, algos::hpke::x25519sha256aes128gcm::makeOpen(kp1.sk));
  auto keyStates = std::make_unique<HpkeOpenKeyStates>(std::move(keys));
  HpkeOpenCrypto opener(std::move(keyStates));

  auto decrypted = opener.open(ciphertext, info, aad);
  EXPECT_EQ(decrypted, plaintext);
}

TEST(HpkeOpenCryptoTest, OpenSucceedsWithDuplicateHeaders) {
  auto kp1 = generateX25519Keypair();
  auto kp2 = generateX25519Keypair();
  std::vector<std::uint8_t> header{0x01};

  auto sealer = makeSealCrypto(header, kp1.pk);

  std::vector<std::uint8_t> plaintext{'t', 'e', 's', 't'};
  std::vector<std::uint8_t> info;
  std::vector<std::uint8_t> aad;
  auto ciphertext = sealer->seal(plaintext, info, aad);

  // Wrong key first, correct key second — same header
  std::vector<IHpkeOpenKeyStates::Key> keys;
  keys.emplace_back(
      header, algos::hpke::x25519sha256aes128gcm::makeOpen(kp2.sk));
  keys.emplace_back(
      header, algos::hpke::x25519sha256aes128gcm::makeOpen(kp1.sk));
  auto keyStates = std::make_unique<HpkeOpenKeyStates>(std::move(keys));
  HpkeOpenCrypto opener(std::move(keyStates));

  auto decrypted = opener.open(ciphertext, info, aad);
  EXPECT_EQ(decrypted, plaintext);
}

TEST(HpkeOpenCryptoTest, ConstructorThrowsOnNullKeyStates) {
  EXPECT_THROW(HpkeOpenCrypto(nullptr), CryptoInitializationException);
}

TEST(HpkeOpenCryptoTest, ConstructorThrowsOnNullLogger) {
  auto kp = generateX25519Keypair();
  auto open = algos::hpke::x25519sha256aes128gcm::makeOpen(kp.sk);
  std::vector<IHpkeOpenKeyStates::Key> keys;
  keys.emplace_back(std::vector<std::uint8_t>{0x01}, std::move(open));
  auto keyStates = std::make_unique<HpkeOpenKeyStates>(std::move(keys));
  EXPECT_THROW(
      HpkeOpenCrypto(std::move(keyStates), nullptr),
      CryptoInitializationException);
}

} // namespace
} // namespace cryptz
