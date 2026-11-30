// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/primitives/hpke/hpke-xwing-sha256-aes128gcm/HpkeXWingSha256Aes128Gcm.h"

#include <array>
#include <cstdint>
#include <memory>
#include <span>
#include <vector>

#include <gtest/gtest.h>

#include "xsec_crypto/cryptz/cpp/primitives/kem/xwing/XWing.h"

namespace {

using cryptz::primitives::kem::xwing::kCiphertextSize;
using cryptz::primitives::kem::xwing::kPrivateKeySize;
using cryptz::primitives::kem::xwing::kPublicKeySize;

constexpr std::size_t kTagLen = 16;

struct XWingKeypair {
  std::vector<std::uint8_t> sk;
  std::vector<std::uint8_t> pk;
};

XWingKeypair generateXWingKeypair() {
  auto kem = cryptz::primitives::kem::xwing::make();
  XWingKeypair kp;
  kp.sk.resize(kPrivateKeySize);
  kp.pk.resize(kPublicKeySize);
  bool ok = kem->generateKeyPair(kp.sk, kp.pk);
  assert(ok);
  (void)ok;
  return kp;
}

struct SealResult {
  std::vector<std::uint8_t> enc{};
  std::vector<std::uint8_t> ciphertext{};
  bool success{false};
};

SealResult seal(
    const cryptz::primitives::hpke::Hpke& hpke,
    std::span<const std::uint8_t> pk,
    std::span<const std::uint8_t> info,
    std::span<const std::uint8_t> aad,
    std::span<const std::uint8_t> plaintext) {
  SealResult result;
  result.enc.resize(kCiphertextSize);
  result.ciphertext.resize(plaintext.size() + kTagLen);
  result.success = hpke.singleShotSealBase(
      pk, info, aad, plaintext, result.enc, result.ciphertext);
  return result;
}

} // namespace

TEST(HpkeXWingSha256Aes128GcmTest, BasicSealOpenRoundTrip) {
  const auto hpke = cryptz::primitives::hpke::xwingsha256aes128gcm::make();
  ASSERT_NE(hpke, nullptr);
  const auto kp = generateXWingKeypair();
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

TEST(HpkeXWingSha256Aes128GcmTest, CorruptionDetectionBadCiphertext) {
  const auto hpke = cryptz::primitives::hpke::xwingsha256aes128gcm::make();
  ASSERT_NE(hpke, nullptr);
  const auto kp = generateXWingKeypair();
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

TEST(HpkeXWingSha256Aes128GcmTest, CorruptionDetectionBadEncapsulatedKey) {
  const auto hpke = cryptz::primitives::hpke::xwingsha256aes128gcm::make();
  ASSERT_NE(hpke, nullptr);
  const auto kp = generateXWingKeypair();
  const std::array<std::uint8_t, 5> plaintext = {1, 2, 3, 4, 5};

  const auto sealed = seal(*hpke, kp.pk, {}, {}, plaintext);
  ASSERT_TRUE(sealed.success);

  // Flip a byte in the middle of the encapsulated key.
  auto corruptEnc = sealed.enc;
  corruptEnc[kCiphertextSize / 2] ^= 1;

  std::vector<std::uint8_t> decrypted(plaintext.size());
  const bool opened = hpke->singleShotOpenBase(
      corruptEnc, kp.sk, {}, {}, sealed.ciphertext, decrypted);
  EXPECT_FALSE(opened);
}

TEST(HpkeXWingSha256Aes128GcmTest, CorruptionDetectionBadReceiverPrivateKey) {
  const auto hpke = cryptz::primitives::hpke::xwingsha256aes128gcm::make();
  ASSERT_NE(hpke, nullptr);
  const auto kp = generateXWingKeypair();
  const std::array<std::uint8_t, 5> plaintext = {1, 2, 3, 4, 5};

  const auto sealed = seal(*hpke, kp.pk, {}, {}, plaintext);
  ASSERT_TRUE(sealed.success);

  auto corruptSk = kp.sk;
  corruptSk[kPrivateKeySize / 2] ^= 0x10;

  std::vector<std::uint8_t> decrypted(plaintext.size());
  const bool opened = hpke->singleShotOpenBase(
      sealed.enc, corruptSk, {}, {}, sealed.ciphertext, decrypted);
  EXPECT_FALSE(opened);
}

TEST(HpkeXWingSha256Aes128GcmTest, EmptyPlaintextWithAad) {
  const auto hpke = cryptz::primitives::hpke::xwingsha256aes128gcm::make();
  ASSERT_NE(hpke, nullptr);
  const auto kp = generateXWingKeypair();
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

  auto badAad = std::vector<std::uint8_t>(aad.begin(), aad.end());
  badAad[0] ^= 1;
  std::vector<std::uint8_t> decrypted2;
  const bool opened2 = hpke->singleShotOpenBase(
      sealed.enc, kp.sk, {}, badAad, sealed.ciphertext, decrypted2);
  EXPECT_FALSE(opened2);
}

TEST(HpkeXWingSha256Aes128GcmTest, EmptyPlaintextAndEmptyAad) {
  const auto hpke = cryptz::primitives::hpke::xwingsha256aes128gcm::make();
  ASSERT_NE(hpke, nullptr);
  const auto kp = generateXWingKeypair();

  const auto sealed = seal(*hpke, kp.pk, {}, {}, {});
  ASSERT_TRUE(sealed.success);
  EXPECT_EQ(sealed.ciphertext.size(), kTagLen);

  std::vector<std::uint8_t> decrypted;
  const bool opened = hpke->singleShotOpenBase(
      sealed.enc, kp.sk, {}, {}, sealed.ciphertext, decrypted);
  ASSERT_TRUE(opened);
  EXPECT_TRUE(decrypted.empty());
}

TEST(HpkeXWingSha256Aes128GcmTest, LargePlaintext) {
  const auto hpke = cryptz::primitives::hpke::xwingsha256aes128gcm::make();
  ASSERT_NE(hpke, nullptr);
  const auto kp = generateXWingKeypair();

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

TEST(HpkeXWingSha256Aes128GcmTest, WrongReceiverPublicKeySizeRejected) {
  const auto hpke = cryptz::primitives::hpke::xwingsha256aes128gcm::make();
  ASSERT_NE(hpke, nullptr);
  const std::array<std::uint8_t, 4> plaintext = {1, 2, 3, 4};

  for (const std::size_t badSize : {32u, 1215u, 1217u}) {
    const std::vector<std::uint8_t> badPk(badSize, 0x42);
    std::vector<std::uint8_t> enc(kCiphertextSize);
    std::vector<std::uint8_t> ct(plaintext.size() + kTagLen);
    const bool ok = hpke->singleShotSealBase(badPk, {}, {}, plaintext, enc, ct);
    EXPECT_FALSE(ok) << "Size " << badSize;
  }
}

TEST(HpkeXWingSha256Aes128GcmTest, WrongReceiverPrivateKeySizeRejected) {
  const auto hpke = cryptz::primitives::hpke::xwingsha256aes128gcm::make();
  ASSERT_NE(hpke, nullptr);
  const auto kp = generateXWingKeypair();
  const std::array<std::uint8_t, 4> plaintext = {1, 2, 3, 4};

  const auto sealed = seal(*hpke, kp.pk, {}, {}, plaintext);
  ASSERT_TRUE(sealed.success);

  for (const std::size_t badSize : {32u, 2431u, 2433u}) {
    const std::vector<std::uint8_t> badSk(badSize, 0x42);
    std::vector<std::uint8_t> decrypted(plaintext.size());
    const bool ok = hpke->singleShotOpenBase(
        sealed.enc, badSk, {}, {}, sealed.ciphertext, decrypted);
    EXPECT_FALSE(ok) << "Size " << badSize;
  }
}

TEST(HpkeXWingSha256Aes128GcmTest, WrongEncapsulatedSizeRejected) {
  const auto hpke = cryptz::primitives::hpke::xwingsha256aes128gcm::make();
  ASSERT_NE(hpke, nullptr);
  const auto kp = generateXWingKeypair();
  const std::array<std::uint8_t, 4> plaintext = {1, 2, 3, 4};

  const auto sealed = seal(*hpke, kp.pk, {}, {}, plaintext);
  ASSERT_TRUE(sealed.success);

  for (const std::size_t badSize : {32u, 1119u, 1121u}) {
    const std::vector<std::uint8_t> badEnc(badSize, 0x42);
    std::vector<std::uint8_t> decrypted(plaintext.size());
    const bool ok = hpke->singleShotOpenBase(
        badEnc, kp.sk, {}, {}, sealed.ciphertext, decrypted);
    EXPECT_FALSE(ok) << "Size " << badSize;
  }
}

TEST(HpkeXWingSha256Aes128GcmTest, PlaintextZeroedOnAuthFailure) {
  const auto hpke = cryptz::primitives::hpke::xwingsha256aes128gcm::make();
  ASSERT_NE(hpke, nullptr);
  const auto kp = generateXWingKeypair();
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
    HpkeXWingSha256Aes128GcmTest,
    DifferentReceiversProduceDifferentCiphertexts) {
  const auto hpke = cryptz::primitives::hpke::xwingsha256aes128gcm::make();
  ASSERT_NE(hpke, nullptr);
  const auto kp1 = generateXWingKeypair();
  const auto kp2 = generateXWingKeypair();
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

TEST(HpkeXWingSha256Aes128GcmTest, EachSealProducesDifferentCiphertexts) {
  const auto hpke = cryptz::primitives::hpke::xwingsha256aes128gcm::make();
  ASSERT_NE(hpke, nullptr);
  const auto kp = generateXWingKeypair();
  const std::array<std::uint8_t, 8> plaintext = {1, 2, 3, 4, 5, 6, 7, 8};

  const auto sealed1 = seal(*hpke, kp.pk, {}, {}, plaintext);
  ASSERT_TRUE(sealed1.success);
  const auto sealed2 = seal(*hpke, kp.pk, {}, {}, plaintext);
  ASSERT_TRUE(sealed2.success);

  EXPECT_NE(sealed1.enc, sealed2.enc);
  EXPECT_NE(sealed1.ciphertext, sealed2.ciphertext);
}

TEST(HpkeXWingSha256Aes128GcmTest, InfoMismatchCausesOpenFailure) {
  const auto hpke = cryptz::primitives::hpke::xwingsha256aes128gcm::make();
  ASSERT_NE(hpke, nullptr);
  const auto kp = generateXWingKeypair();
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

TEST(HpkeXWingSha256Aes128GcmTest, AadMismatchCausesOpenFailure) {
  const auto hpke = cryptz::primitives::hpke::xwingsha256aes128gcm::make();
  ASSERT_NE(hpke, nullptr);
  const auto kp = generateXWingKeypair();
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

TEST(HpkeXWingSha256Aes128GcmTest, CrossKeypairOpenFailure) {
  const auto hpke = cryptz::primitives::hpke::xwingsha256aes128gcm::make();
  ASSERT_NE(hpke, nullptr);
  const auto kpA = generateXWingKeypair();
  const auto kpB = generateXWingKeypair();
  const std::array<std::uint8_t, 8> plaintext = {1, 2, 3, 4, 5, 6, 7, 8};

  const auto sealed = seal(*hpke, kpA.pk, {}, {}, plaintext);
  ASSERT_TRUE(sealed.success);

  std::vector<std::uint8_t> decrypted(plaintext.size());
  const bool opened = hpke->singleShotOpenBase(
      sealed.enc, kpB.sk, {}, {}, sealed.ciphertext, decrypted);
  EXPECT_FALSE(opened);
}
