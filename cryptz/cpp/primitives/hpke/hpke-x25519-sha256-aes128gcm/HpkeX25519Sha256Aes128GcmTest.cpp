// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/primitives/hpke/hpke-x25519-sha256-aes128gcm/HpkeX25519Sha256Aes128Gcm.h"

#include <array>
#include <cstdint>
#include <memory>
#include <span>
#include <string_view>
#include <vector>

#include <gtest/gtest.h>

#include "xsec_crypto/cryptz/cpp/utils/X25519TestHelpers.h"

namespace {

using cryptz::util::generateX25519Keypair;
using cryptz::util::X25519Keypair;

constexpr std::size_t kKeyLen = 32;
constexpr std::size_t kTagLen = 16;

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

struct SealResult {
  std::array<std::uint8_t, kKeyLen> enc;
  std::vector<std::uint8_t> ciphertext;
  bool success;
};

SealResult seal(
    const cryptz::primitives::hpke::Hpke& hpke,
    std::span<const std::uint8_t> pk,
    std::span<const std::uint8_t> info,
    std::span<const std::uint8_t> aad,
    std::span<const std::uint8_t> plaintext) {
  SealResult result;
  result.ciphertext.resize(plaintext.size() + kTagLen);
  result.success = hpke.singleShotSealBase(
      pk, info, aad, plaintext, result.enc, result.ciphertext);
  return result;
}

} // namespace

TEST(HpkeX25519Sha256Aes128GcmTest, BasicSealOpenRoundTrip) {
  const auto hpke = cryptz::primitives::hpke::x25519sha256aes128gcm::make();
  ASSERT_NE(hpke, nullptr);
  const auto kp = generateX25519Keypair();
  const std::string msg = "hello world";
  const std::span<const std::uint8_t> plaintext(
      reinterpret_cast<const std::uint8_t*>(msg.data()), msg.size());

  const auto sealed = seal(*hpke, kp.pk, {}, {}, plaintext);
  ASSERT_TRUE(sealed.success);

  std::vector<std::uint8_t> decrypted(msg.size());
  const bool opened = hpke->singleShotOpenBase(
      sealed.enc, kp.sk, {}, {}, sealed.ciphertext, decrypted);
  ASSERT_TRUE(opened);
  EXPECT_EQ(
      decrypted, std::vector<std::uint8_t>(plaintext.begin(), plaintext.end()));
}

TEST(HpkeX25519Sha256Aes128GcmTest, RfcTestVector) {
  const auto hpke = cryptz::primitives::hpke::x25519sha256aes128gcm::make();
  ASSERT_NE(hpke, nullptr);

  const auto skRm = hexToBytes(
      "4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8");
  const auto pkRm = hexToBytes(
      "3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d");
  const auto enc = hexToBytes(
      "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431");
  const auto info = hexToBytes("4f6465206f6e2061204772656369616e2055726e");
  const auto aad = hexToBytes("436f756e742d30");
  const auto expectedPlaintext =
      hexToBytes("4265617574792069732074727574682c20747275746820626561757479");
  const auto ciphertext = hexToBytes(
      "f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a");

  // Test open side with known test vector.
  std::vector<std::uint8_t> decrypted(ciphertext.size() - kTagLen);
  const bool opened =
      hpke->singleShotOpenBase(enc, skRm, info, aad, ciphertext, decrypted);
  ASSERT_TRUE(opened);
  EXPECT_EQ(decrypted, expectedPlaintext);

  // Test round-trip with the same receiver keypair.
  const auto sealed = seal(*hpke, pkRm, info, aad, expectedPlaintext);
  ASSERT_TRUE(sealed.success);

  std::vector<std::uint8_t> roundTripped(expectedPlaintext.size());
  const bool opened2 = hpke->singleShotOpenBase(
      sealed.enc, skRm, info, aad, sealed.ciphertext, roundTripped);
  ASSERT_TRUE(opened2);
  EXPECT_EQ(roundTripped, expectedPlaintext);
}

TEST(HpkeX25519Sha256Aes128GcmTest, CorruptionDetectionBadReceiverPublicKey) {
  const auto hpke = cryptz::primitives::hpke::x25519sha256aes128gcm::make();
  ASSERT_NE(hpke, nullptr);
  const auto kp = generateX25519Keypair();
  const std::array<std::uint8_t, 5> plaintext = {1, 2, 3, 4, 5};

  for (std::size_t i = 0; i < kKeyLen; ++i) {
    auto corruptPk = kp.pk;
    corruptPk[i] ^= 1;

    auto sealed = seal(*hpke, corruptPk, {}, {}, plaintext);
    if (!sealed.success) {
      continue;
    }
    std::vector<std::uint8_t> decrypted(plaintext.size());
    const bool opened = hpke->singleShotOpenBase(
        sealed.enc, kp.sk, {}, {}, sealed.ciphertext, decrypted);
    EXPECT_FALSE(opened) << "Byte position " << i;
  }
}

TEST(HpkeX25519Sha256Aes128GcmTest, CorruptionDetectionBadEncapsulatedKey) {
  const auto hpke = cryptz::primitives::hpke::x25519sha256aes128gcm::make();
  ASSERT_NE(hpke, nullptr);
  const auto kp = generateX25519Keypair();
  const std::array<std::uint8_t, 5> plaintext = {1, 2, 3, 4, 5};

  const auto sealed = seal(*hpke, kp.pk, {}, {}, plaintext);
  ASSERT_TRUE(sealed.success);

  for (std::size_t i = 0; i < kKeyLen; ++i) {
    auto corruptEnc = sealed.enc;
    corruptEnc[i] ^= 1;

    std::vector<std::uint8_t> decrypted(plaintext.size());
    const bool opened = hpke->singleShotOpenBase(
        corruptEnc, kp.sk, {}, {}, sealed.ciphertext, decrypted);
    EXPECT_FALSE(opened) << "Byte position " << i;
  }
}

TEST(HpkeX25519Sha256Aes128GcmTest, CorruptionDetectionBadCiphertext) {
  const auto hpke = cryptz::primitives::hpke::x25519sha256aes128gcm::make();
  ASSERT_NE(hpke, nullptr);
  const auto kp = generateX25519Keypair();
  const std::array<std::uint8_t, 5> plaintext = {1, 2, 3, 4, 5};

  const auto sealed = seal(*hpke, kp.pk, {}, {}, plaintext);
  ASSERT_TRUE(sealed.success);

  for (std::size_t i = 0; i < sealed.ciphertext.size(); ++i) {
    auto corruptCt = sealed.ciphertext;
    corruptCt[i] ^= 1;

    std::vector<std::uint8_t> decrypted(plaintext.size());
    const bool opened = hpke->singleShotOpenBase(
        sealed.enc, kp.sk, {}, {}, corruptCt, decrypted);
    EXPECT_FALSE(opened) << "Byte position " << i;
  }
}

TEST(HpkeX25519Sha256Aes128GcmTest, CorruptionDetectionBadReceiverPrivateKey) {
  const auto hpke = cryptz::primitives::hpke::x25519sha256aes128gcm::make();
  ASSERT_NE(hpke, nullptr);
  const auto kp = generateX25519Keypair();
  const std::array<std::uint8_t, 5> plaintext = {1, 2, 3, 4, 5};

  const auto sealed = seal(*hpke, kp.pk, {}, {}, plaintext);
  ASSERT_TRUE(sealed.success);

  for (std::size_t i = 0; i < kKeyLen; ++i) {
    auto corruptSk = kp.sk;
    // Use bit 4 to avoid X25519 private key clamping on byte 0 (bits 0-2)
    // and byte 31 (bits 6-7).
    corruptSk[i] ^= 0x10;

    std::vector<std::uint8_t> decrypted(plaintext.size());
    const bool opened = hpke->singleShotOpenBase(
        sealed.enc, corruptSk, {}, {}, sealed.ciphertext, decrypted);
    EXPECT_FALSE(opened) << "Byte position " << i;
  }
}

TEST(HpkeX25519Sha256Aes128GcmTest, EmptyPlaintextWithAad) {
  const auto hpke = cryptz::primitives::hpke::x25519sha256aes128gcm::make();
  ASSERT_NE(hpke, nullptr);
  const auto kp = generateX25519Keypair();
  const std::string aadStr = "some aad";
  const std::span<const std::uint8_t> aad(
      reinterpret_cast<const std::uint8_t*>(aadStr.data()), aadStr.size());

  const auto sealed = seal(*hpke, kp.pk, {}, aad, {});
  ASSERT_TRUE(sealed.success);
  EXPECT_EQ(sealed.ciphertext.size(), kTagLen);

  std::vector<std::uint8_t> decrypted;
  const bool opened = hpke->singleShotOpenBase(
      sealed.enc, kp.sk, {}, aad, sealed.ciphertext, decrypted);
  ASSERT_TRUE(opened);
  EXPECT_TRUE(decrypted.empty());

  // Flip a bit in AAD and assert open fails.
  auto badAad = std::vector<std::uint8_t>(aad.begin(), aad.end());
  badAad[0] ^= 1;
  std::vector<std::uint8_t> decrypted2;
  const bool opened2 = hpke->singleShotOpenBase(
      sealed.enc, kp.sk, {}, badAad, sealed.ciphertext, decrypted2);
  EXPECT_FALSE(opened2);
}

TEST(HpkeX25519Sha256Aes128GcmTest, EmptyPlaintextAndEmptyAad) {
  const auto hpke = cryptz::primitives::hpke::x25519sha256aes128gcm::make();
  ASSERT_NE(hpke, nullptr);
  const auto kp = generateX25519Keypair();

  const auto sealed = seal(*hpke, kp.pk, {}, {}, {});
  ASSERT_TRUE(sealed.success);
  EXPECT_EQ(sealed.ciphertext.size(), kTagLen);

  std::vector<std::uint8_t> decrypted;
  const bool opened = hpke->singleShotOpenBase(
      sealed.enc, kp.sk, {}, {}, sealed.ciphertext, decrypted);
  ASSERT_TRUE(opened);
  EXPECT_TRUE(decrypted.empty());
}

TEST(HpkeX25519Sha256Aes128GcmTest, NonEmptyPlaintextEmptyInfo) {
  const auto hpke = cryptz::primitives::hpke::x25519sha256aes128gcm::make();
  ASSERT_NE(hpke, nullptr);
  const auto kp = generateX25519Keypair();
  const std::array<std::uint8_t, 4> plaintext = {0xDE, 0xAD, 0xBE, 0xEF};
  const std::string aadStr = "test aad";
  const std::span<const std::uint8_t> aad(
      reinterpret_cast<const std::uint8_t*>(aadStr.data()), aadStr.size());

  const auto sealed = seal(*hpke, kp.pk, {}, aad, plaintext);
  ASSERT_TRUE(sealed.success);

  std::vector<std::uint8_t> decrypted(plaintext.size());
  const bool opened = hpke->singleShotOpenBase(
      sealed.enc, kp.sk, {}, aad, sealed.ciphertext, decrypted);
  ASSERT_TRUE(opened);
  EXPECT_EQ(
      decrypted, std::vector<std::uint8_t>(plaintext.begin(), plaintext.end()));
}

TEST(HpkeX25519Sha256Aes128GcmTest, NonEmptyPlaintextEmptyAad) {
  const auto hpke = cryptz::primitives::hpke::x25519sha256aes128gcm::make();
  ASSERT_NE(hpke, nullptr);
  const auto kp = generateX25519Keypair();
  const std::array<std::uint8_t, 4> plaintext = {0xDE, 0xAD, 0xBE, 0xEF};
  const std::string infoStr = "test info";
  const std::span<const std::uint8_t> info(
      reinterpret_cast<const std::uint8_t*>(infoStr.data()), infoStr.size());

  const auto sealed = seal(*hpke, kp.pk, info, {}, plaintext);
  ASSERT_TRUE(sealed.success);

  std::vector<std::uint8_t> decrypted(plaintext.size());
  const bool opened = hpke->singleShotOpenBase(
      sealed.enc, kp.sk, info, {}, sealed.ciphertext, decrypted);
  ASSERT_TRUE(opened);
  EXPECT_EQ(
      decrypted, std::vector<std::uint8_t>(plaintext.begin(), plaintext.end()));
}

TEST(HpkeX25519Sha256Aes128GcmTest, NonEmptyPlaintextEmptyInfoAndAad) {
  const auto hpke = cryptz::primitives::hpke::x25519sha256aes128gcm::make();
  ASSERT_NE(hpke, nullptr);
  const auto kp = generateX25519Keypair();
  const std::array<std::uint8_t, 4> plaintext = {0xDE, 0xAD, 0xBE, 0xEF};

  const auto sealed = seal(*hpke, kp.pk, {}, {}, plaintext);
  ASSERT_TRUE(sealed.success);

  std::vector<std::uint8_t> decrypted(plaintext.size());
  const bool opened = hpke->singleShotOpenBase(
      sealed.enc, kp.sk, {}, {}, sealed.ciphertext, decrypted);
  ASSERT_TRUE(opened);
  EXPECT_EQ(
      decrypted, std::vector<std::uint8_t>(plaintext.begin(), plaintext.end()));
}

TEST(HpkeX25519Sha256Aes128GcmTest, LargePlaintext) {
  const auto hpke = cryptz::primitives::hpke::x25519sha256aes128gcm::make();
  ASSERT_NE(hpke, nullptr);
  const auto kp = generateX25519Keypair();

  constexpr std::size_t kSize = 1024 * 1024;
  std::vector<std::uint8_t> plaintext(kSize);
  for (std::size_t i = 0; i < kSize; ++i) {
    plaintext[i] = static_cast<std::uint8_t>(i & 0xFF);
  }

  const auto sealed = seal(*hpke, kp.pk, {}, {}, plaintext);
  ASSERT_TRUE(sealed.success);

  std::vector<std::uint8_t> decrypted(kSize);
  const bool opened = hpke->singleShotOpenBase(
      sealed.enc, kp.sk, {}, {}, sealed.ciphertext, decrypted);
  ASSERT_TRUE(opened);
  EXPECT_EQ(decrypted, plaintext);
}

TEST(HpkeX25519Sha256Aes128GcmTest, WrongReceiverPublicKeySizeRejected) {
  const auto hpke = cryptz::primitives::hpke::x25519sha256aes128gcm::make();
  ASSERT_NE(hpke, nullptr);
  const std::array<std::uint8_t, 4> plaintext = {1, 2, 3, 4};

  for (const std::size_t badSize : {16u, 31u, 33u}) {
    const std::vector<std::uint8_t> badPk(badSize, 0x42);
    std::array<std::uint8_t, kKeyLen> enc{};
    std::vector<std::uint8_t> ct(plaintext.size() + kTagLen);
    const bool ok = hpke->singleShotSealBase(badPk, {}, {}, plaintext, enc, ct);
    EXPECT_FALSE(ok) << "Size " << badSize;
  }
}

TEST(HpkeX25519Sha256Aes128GcmTest, WrongReceiverPrivateKeySizeRejected) {
  const auto hpke = cryptz::primitives::hpke::x25519sha256aes128gcm::make();
  ASSERT_NE(hpke, nullptr);
  const auto kp = generateX25519Keypair();
  const std::array<std::uint8_t, 4> plaintext = {1, 2, 3, 4};

  const auto sealed = seal(*hpke, kp.pk, {}, {}, plaintext);
  ASSERT_TRUE(sealed.success);

  for (const std::size_t badSize : {16u, 31u, 33u}) {
    const std::vector<std::uint8_t> badSk(badSize, 0x42);
    std::vector<std::uint8_t> decrypted(plaintext.size());
    const bool ok = hpke->singleShotOpenBase(
        sealed.enc, badSk, {}, {}, sealed.ciphertext, decrypted);
    EXPECT_FALSE(ok) << "Size " << badSize;
  }
}

TEST(HpkeX25519Sha256Aes128GcmTest, WrongEncapsulatedSizeRejected) {
  const auto hpke = cryptz::primitives::hpke::x25519sha256aes128gcm::make();
  ASSERT_NE(hpke, nullptr);
  const auto kp = generateX25519Keypair();
  const std::array<std::uint8_t, 4> plaintext = {1, 2, 3, 4};

  const auto sealed = seal(*hpke, kp.pk, {}, {}, plaintext);
  ASSERT_TRUE(sealed.success);

  for (const std::size_t badSize : {16u, 31u, 33u}) {
    const std::vector<std::uint8_t> badEnc(badSize, 0x42);
    std::vector<std::uint8_t> decrypted(plaintext.size());
    const bool ok = hpke->singleShotOpenBase(
        badEnc, kp.sk, {}, {}, sealed.ciphertext, decrypted);
    EXPECT_FALSE(ok) << "Size " << badSize;
  }
}

TEST(HpkeX25519Sha256Aes128GcmTest, PlaintextZeroedOnAuthFailure) {
  const auto hpke = cryptz::primitives::hpke::x25519sha256aes128gcm::make();
  ASSERT_NE(hpke, nullptr);
  const auto kp = generateX25519Keypair();
  const std::array<std::uint8_t, 8> plaintext = {1, 2, 3, 4, 5, 6, 7, 8};

  const auto sealed = seal(*hpke, kp.pk, {}, {}, plaintext);
  ASSERT_TRUE(sealed.success);

  auto corruptCt = sealed.ciphertext;
  corruptCt.back() ^= 1;

  std::vector<std::uint8_t> decrypted(plaintext.size(), 0xAA);
  const bool opened =
      hpke->singleShotOpenBase(sealed.enc, kp.sk, {}, {}, corruptCt, decrypted);
  EXPECT_FALSE(opened);

  const std::vector<std::uint8_t> zeros(plaintext.size(), 0x00);
  EXPECT_EQ(decrypted, zeros);
}

TEST(
    HpkeX25519Sha256Aes128GcmTest,
    DifferentReceiversProduceDifferentCiphertexts) {
  const auto hpke = cryptz::primitives::hpke::x25519sha256aes128gcm::make();
  ASSERT_NE(hpke, nullptr);
  const auto kp1 = generateX25519Keypair();
  const auto kp2 = generateX25519Keypair();
  const std::array<std::uint8_t, 8> plaintext = {1, 2, 3, 4, 5, 6, 7, 8};
  const std::string infoStr = "info";
  const std::span<const std::uint8_t> info(
      reinterpret_cast<const std::uint8_t*>(infoStr.data()), infoStr.size());
  const std::string aadStr = "aad";
  const std::span<const std::uint8_t> aad(
      reinterpret_cast<const std::uint8_t*>(aadStr.data()), aadStr.size());

  const auto sealed1 = seal(*hpke, kp1.pk, info, aad, plaintext);
  ASSERT_TRUE(sealed1.success);
  const auto sealed2 = seal(*hpke, kp2.pk, info, aad, plaintext);
  ASSERT_TRUE(sealed2.success);

  EXPECT_NE(sealed1.ciphertext, sealed2.ciphertext);
}

TEST(HpkeX25519Sha256Aes128GcmTest, EachSealProducesDifferentCiphertexts) {
  const auto hpke = cryptz::primitives::hpke::x25519sha256aes128gcm::make();
  ASSERT_NE(hpke, nullptr);
  const auto kp = generateX25519Keypair();
  const std::array<std::uint8_t, 8> plaintext = {1, 2, 3, 4, 5, 6, 7, 8};

  const auto sealed1 = seal(*hpke, kp.pk, {}, {}, plaintext);
  ASSERT_TRUE(sealed1.success);
  const auto sealed2 = seal(*hpke, kp.pk, {}, {}, plaintext);
  ASSERT_TRUE(sealed2.success);

  EXPECT_NE(sealed1.enc, sealed2.enc);
  EXPECT_NE(sealed1.ciphertext, sealed2.ciphertext);
}

TEST(HpkeX25519Sha256Aes128GcmTest, InfoMismatchCausesOpenFailure) {
  const auto hpke = cryptz::primitives::hpke::x25519sha256aes128gcm::make();
  ASSERT_NE(hpke, nullptr);
  const auto kp = generateX25519Keypair();
  const std::array<std::uint8_t, 4> plaintext = {1, 2, 3, 4};
  const std::string info1Str = "info1";
  const std::span<const std::uint8_t> info1(
      reinterpret_cast<const std::uint8_t*>(info1Str.data()), info1Str.size());

  const auto sealed = seal(*hpke, kp.pk, info1, {}, plaintext);
  ASSERT_TRUE(sealed.success);

  const std::string info2Str = "info2";
  const std::span<const std::uint8_t> info2(
      reinterpret_cast<const std::uint8_t*>(info2Str.data()), info2Str.size());

  std::vector<std::uint8_t> decrypted(plaintext.size());
  const bool opened = hpke->singleShotOpenBase(
      sealed.enc, kp.sk, info2, {}, sealed.ciphertext, decrypted);
  EXPECT_FALSE(opened);
}

TEST(HpkeX25519Sha256Aes128GcmTest, AadMismatchCausesOpenFailure) {
  const auto hpke = cryptz::primitives::hpke::x25519sha256aes128gcm::make();
  ASSERT_NE(hpke, nullptr);
  const auto kp = generateX25519Keypair();
  const std::array<std::uint8_t, 4> plaintext = {1, 2, 3, 4};
  const std::string aad1Str = "aad1";
  const std::span<const std::uint8_t> aad1(
      reinterpret_cast<const std::uint8_t*>(aad1Str.data()), aad1Str.size());

  const auto sealed = seal(*hpke, kp.pk, {}, aad1, plaintext);
  ASSERT_TRUE(sealed.success);

  const std::string aad2Str = "aad2";
  const std::span<const std::uint8_t> aad2(
      reinterpret_cast<const std::uint8_t*>(aad2Str.data()), aad2Str.size());

  std::vector<std::uint8_t> decrypted(plaintext.size());
  const bool opened = hpke->singleShotOpenBase(
      sealed.enc, kp.sk, {}, aad2, sealed.ciphertext, decrypted);
  EXPECT_FALSE(opened);
}

TEST(HpkeX25519Sha256Aes128GcmTest, CrossKeypairOpenFailure) {
  const auto hpke = cryptz::primitives::hpke::x25519sha256aes128gcm::make();
  ASSERT_NE(hpke, nullptr);
  const auto kpA = generateX25519Keypair();
  const auto kpB = generateX25519Keypair();
  const std::array<std::uint8_t, 8> plaintext = {1, 2, 3, 4, 5, 6, 7, 8};

  const auto sealed = seal(*hpke, kpA.pk, {}, {}, plaintext);
  ASSERT_TRUE(sealed.success);

  std::vector<std::uint8_t> decrypted(plaintext.size());
  const bool opened = hpke->singleShotOpenBase(
      sealed.enc, kpB.sk, {}, {}, sealed.ciphertext, decrypted);
  EXPECT_FALSE(opened);
}
