// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/algos/ecdh/p256/EcdhP256.h"

#include <array>
#include <cstdint>
#include <string>
#include <vector>

#include <gtest/gtest.h>

#include "xsec_crypto/cryptz/cpp/primitives/ecdh/p256/P256.h"

namespace cryptz::algos::ecdh::p256 {
namespace {

constexpr std::size_t kPrivateKeySize = 32;
constexpr std::size_t kPublicKeySize = 65;
constexpr std::size_t kSharedSecretSize = 32;

// RFC 5903 Section 8.1, 256-bit Random ECP Group.
constexpr const char* kInitiatorSk =
    "c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433";
constexpr const char* kInitiatorPk =
    "04"
    "dad0b65394221cf9b051e1feca5787d098dfe637fc90b9ef945d0c3772581180"
    "5271a0461cdb8252d61f1c456fa3e59ab1f45b33accf5f58389e0577b8990bb3";
constexpr const char* kResponderSk =
    "c6ef9c5d78ae012a011164acb397ce2088685d8f06bf9be0b283ab46476bee53";
constexpr const char* kResponderPk =
    "04"
    "d12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf63"
    "56fbf3ca366cc23e8157854c13c58d6aac23f046ada30f8353e74f33039872ab";
constexpr const char* kSharedSecret =
    "d6840f6b42f6edafd13116e0e12565202fef8e9ece7dce03812464d04b9442de";

constexpr const char* kGroupOrder =
    "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";

std::vector<std::uint8_t> hexToBytes(const std::string& hex) {
  std::vector<std::uint8_t> bytes;
  bytes.reserve(hex.length() / 2);
  for (std::size_t i = 0; i < hex.length(); i += 2) {
    auto byte =
        static_cast<std::uint8_t>(std::stoi(hex.substr(i, 2), nullptr, 16));
    bytes.push_back(byte);
  }
  return bytes;
}

TEST(EcdhP256Test, SizeAccessors) {
  auto ecdh = make(hexToBytes(kInitiatorSk));
  ASSERT_NE(ecdh, nullptr);

  EXPECT_EQ(ecdh->publicKeySize(), kPublicKeySize);
  EXPECT_EQ(ecdh->sharedSecretSize(), kSharedSecretSize);
}

TEST(EcdhP256Test, RfcTestVector) {
  auto initiator = make(hexToBytes(kInitiatorSk));
  ASSERT_NE(initiator, nullptr);
  auto responder = make(hexToBytes(kResponderSk));
  ASSERT_NE(responder, nullptr);

  auto expected = hexToBytes(kSharedSecret);

  std::vector<std::uint8_t> fromInitiator(kSharedSecretSize);
  ASSERT_TRUE(
      initiator->computeSharedSecret(hexToBytes(kResponderPk), fromInitiator));
  EXPECT_EQ(fromInitiator, expected);

  std::vector<std::uint8_t> fromResponder(kSharedSecretSize);
  ASSERT_TRUE(
      responder->computeSharedSecret(hexToBytes(kInitiatorPk), fromResponder));
  EXPECT_EQ(fromResponder, expected);
}

TEST(EcdhP256Test, GeneratedKeyPairRoundTrips) {
  auto primitive = primitives::ecdh::p256::make();
  ASSERT_NE(primitive, nullptr);

  std::array<std::uint8_t, kPrivateKeySize> aliceSk{};
  std::array<std::uint8_t, kPublicKeySize> alicePk{};
  ASSERT_TRUE(primitive->generateKeyPair(aliceSk, alicePk));

  std::array<std::uint8_t, kPrivateKeySize> bobSk{};
  std::array<std::uint8_t, kPublicKeySize> bobPk{};
  ASSERT_TRUE(primitive->generateKeyPair(bobSk, bobPk));

  auto alice = make(aliceSk);
  ASSERT_NE(alice, nullptr);
  auto bob = make(bobSk);
  ASSERT_NE(bob, nullptr);

  std::array<std::uint8_t, kSharedSecretSize> aliceSecret{};
  ASSERT_TRUE(alice->computeSharedSecret(bobPk, aliceSecret));

  std::array<std::uint8_t, kSharedSecretSize> bobSecret{};
  ASSERT_TRUE(bob->computeSharedSecret(alicePk, bobSecret));

  EXPECT_EQ(aliceSecret, bobSecret);
}

TEST(EcdhP256Test, WrongPrivateKeySizeRejectedByMake) {
  for (std::size_t size : {16U, 31U, 33U, 65U}) {
    std::vector<std::uint8_t> sk(size, 0x42);
    EXPECT_EQ(make(sk), nullptr) << "sk size " << size;
  }
}

TEST(EcdhP256Test, OutOfRangePrivateKeyRejectedByMake) {
  std::vector<std::uint8_t> zeroSk(kPrivateKeySize, 0x00);
  EXPECT_EQ(make(zeroSk), nullptr);

  EXPECT_EQ(make(hexToBytes(kGroupOrder)), nullptr);

  std::vector<std::uint8_t> allOnes(kPrivateKeySize, 0xff);
  EXPECT_EQ(make(allOnes), nullptr);
}

TEST(EcdhP256Test, InvalidPeerPublicKeyRejected) {
  auto ecdh = make(hexToBytes(kInitiatorSk));
  ASSERT_NE(ecdh, nullptr);

  std::vector<std::uint8_t> sharedSecret(kSharedSecretSize);

  // Off the curve: the responder key with the low bit of Y flipped.
  auto offCurve = hexToBytes(
      "04"
      "d12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf63"
      "56fbf3ca366cc23e8157854c13c58d6aac23f046ada30f8353e74f33039872aa");
  EXPECT_FALSE(ecdh->computeSharedSecret(offCurve, sharedSecret));

  // Compressed encoding is not accepted.
  auto compressed = hexToBytes(
      "03d12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf63");
  EXPECT_FALSE(ecdh->computeSharedSecret(compressed, sharedSecret));

  std::vector<std::uint8_t> allZero(kPublicKeySize, 0x00);
  EXPECT_FALSE(ecdh->computeSharedSecret(allZero, sharedSecret));
}

TEST(EcdhP256Test, WrongOutputBufferSizesRejected) {
  auto ecdh = make(hexToBytes(kInitiatorSk));
  ASSERT_NE(ecdh, nullptr);

  auto peerPk = hexToBytes(kResponderPk);
  for (std::size_t size : {16U, 31U, 33U, 65U}) {
    std::vector<std::uint8_t> sharedSecret(size);
    EXPECT_FALSE(ecdh->computeSharedSecret(peerPk, sharedSecret))
        << "sharedSecret size " << size;
  }
}

} // namespace
} // namespace cryptz::algos::ecdh::p256
