// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/primitives/ecdh/p256/P256.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <string>
#include <vector>

#include <gtest/gtest.h>

namespace cryptz::primitives::ecdh::p256 {
namespace {

constexpr std::size_t kPrivateKeySize = 32;
constexpr std::size_t kPublicKeySize = 65;
constexpr std::size_t kSharedSecretSize = 32;

// RFC 5903 Section 8.1, 256-bit Random ECP Group. Per RFC 5903 Section 9 the
// shared secret is the x value only.
constexpr const char* kRfc5903InitiatorSk =
    "c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433";
constexpr const char* kRfc5903InitiatorPk =
    "04"
    "dad0b65394221cf9b051e1feca5787d098dfe637fc90b9ef945d0c3772581180"
    "5271a0461cdb8252d61f1c456fa3e59ab1f45b33accf5f58389e0577b8990bb3";
constexpr const char* kRfc5903ResponderSk =
    "c6ef9c5d78ae012a011164acb397ce2088685d8f06bf9be0b283ab46476bee53";
constexpr const char* kRfc5903ResponderPk =
    "04"
    "d12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf63"
    "56fbf3ca366cc23e8157854c13c58d6aac23f046ada30f8353e74f33039872ab";
constexpr const char* kRfc5903SharedSecret =
    "d6840f6b42f6edafd13116e0e12565202fef8e9ece7dce03812464d04b9442de";

// NIST CAVP SP 800-56A ECCCDH Primitive Test Vectors, P-256.
// http://csrc.nist.gov/groups/STM/cavp/documents/components/ecccdhtestvectors.zip
constexpr const char* kCavpAPeerPk =
    "04"
    "700c48f77f56584c5cc632ca65640db91b6bacce3a4df6b42ce7cc838833d287"
    "db71e509e3fd9b060ddb20ba5c51dcc5948d46fbf640dfe0441782cab85fa4ac";
constexpr const char* kCavpASk =
    "7d7dc5f71eb29ddaf80d6214632eeae03d9058af1fb6d22ed80badb62bc1a534";
constexpr const char* kCavpAPk =
    "04"
    "ead218590119e8876b29146ff89ca61770c4edbbf97d38ce385ed281d8a6b230"
    "28af61281fd35e2fa7002523acc85a429cb06ee6648325389f59edfce1405141";
constexpr const char* kCavpASharedSecret =
    "46fc62106420ff012e54a434fbdd2d25ccc5852060561e68040dd7778997bd7b";

constexpr const char* kCavpBPeerPk =
    "04"
    "809f04289c64348c01515eb03d5ce7ac1a8cb9498f5caa50197e58d43a86a7ae"
    "b29d84e811197f25eba8f5194092cb6ff440e26d4421011372461f579271cda3";
constexpr const char* kCavpBSk =
    "38f65d6dce47676044d58ce5139582d568f64bb16098d179dbab07741dd5caf5";
constexpr const char* kCavpBPk =
    "04"
    "119f2f047902782ab0c9e27a54aff5eb9b964829ca99c06b02ddba95b0a3f6d0"
    "8f52b726664cac366fc98ac7a012b2682cbd962e5acb544671d41b9445704d1d";
constexpr const char* kCavpBSharedSecret =
    "057d636096cb80b67a8c038c890e887d1adfa4195e9b3ce241c8a778c59cda67";

// The P-256 group order n and field prime p.
constexpr const char* kGroupOrder =
    "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
constexpr const char* kGroupOrderMinusOne =
    "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550";
constexpr const char* kGroupOrderPlusOne =
    "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632552";
constexpr const char* kFieldPrime =
    "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff";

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

// Test 1: Basic generateKeyPair + dh round-trip
TEST(P256Test, BasicRoundTrip) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  std::array<std::uint8_t, kPrivateKeySize> aliceSk{};
  std::array<std::uint8_t, kPublicKeySize> alicePk{};
  ASSERT_TRUE(ecdh->generateKeyPair(aliceSk, alicePk));

  std::array<std::uint8_t, kPrivateKeySize> bobSk{};
  std::array<std::uint8_t, kPublicKeySize> bobPk{};
  ASSERT_TRUE(ecdh->generateKeyPair(bobSk, bobPk));

  std::array<std::uint8_t, kSharedSecretSize> sharedSecret1{};
  ASSERT_TRUE(ecdh->dh(aliceSk, bobPk, sharedSecret1));

  std::array<std::uint8_t, kSharedSecretSize> sharedSecret2{};
  ASSERT_TRUE(ecdh->dh(bobSk, alicePk, sharedSecret2));

  EXPECT_EQ(sharedSecret1, sharedSecret2);
}

// Test 2: RFC 5903 Section 8.1 -- initiator DH with responder's public key
TEST(P256Test, Rfc5903InitiatorDh) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  auto sk = hexToBytes(kRfc5903InitiatorSk);
  auto peerPk = hexToBytes(kRfc5903ResponderPk);
  auto expectedSecret = hexToBytes(kRfc5903SharedSecret);

  std::vector<std::uint8_t> sharedSecret(kSharedSecretSize);
  ASSERT_TRUE(ecdh->dh(sk, peerPk, sharedSecret));

  EXPECT_EQ(sharedSecret, expectedSecret);
}

// Test 3: RFC 5903 Section 8.1 -- responder DH with initiator's public key
TEST(P256Test, Rfc5903ResponderDh) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  auto sk = hexToBytes(kRfc5903ResponderSk);
  auto peerPk = hexToBytes(kRfc5903InitiatorPk);
  auto expectedSecret = hexToBytes(kRfc5903SharedSecret);

  std::vector<std::uint8_t> sharedSecret(kSharedSecretSize);
  ASSERT_TRUE(ecdh->dh(sk, peerPk, sharedSecret));

  EXPECT_EQ(sharedSecret, expectedSecret);
}

// Test 4: RFC 5903 Section 8.1 -- publicFromPrivate matches expected
TEST(P256Test, Rfc5903PublicFromPrivate) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  auto initiatorSk = hexToBytes(kRfc5903InitiatorSk);
  auto expectedInitiatorPk = hexToBytes(kRfc5903InitiatorPk);

  std::vector<std::uint8_t> initiatorPk(kPublicKeySize);
  ASSERT_TRUE(ecdh->publicFromPrivate(initiatorSk, initiatorPk));
  EXPECT_EQ(initiatorPk, expectedInitiatorPk);

  auto responderSk = hexToBytes(kRfc5903ResponderSk);
  auto expectedResponderPk = hexToBytes(kRfc5903ResponderPk);

  std::vector<std::uint8_t> responderPk(kPublicKeySize);
  ASSERT_TRUE(ecdh->publicFromPrivate(responderSk, responderPk));
  EXPECT_EQ(responderPk, expectedResponderPk);
}

// Test 5: Corruption detection -- bad private key.
TEST(P256Test, CorruptionDetectionBadPrivateKey) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  std::array<std::uint8_t, kPrivateKeySize> sk{};
  std::array<std::uint8_t, kPublicKeySize> pk{};
  ASSERT_TRUE(ecdh->generateKeyPair(sk, pk));

  std::array<std::uint8_t, kPrivateKeySize> peerSk{};
  std::array<std::uint8_t, kPublicKeySize> peerPk{};
  ASSERT_TRUE(ecdh->generateKeyPair(peerSk, peerPk));

  std::array<std::uint8_t, kSharedSecretSize> sharedSecret{};
  ASSERT_TRUE(ecdh->dh(sk, peerPk, sharedSecret));

  for (std::size_t i = 0; i < kPrivateKeySize; ++i) {
    for (int bit = 0; bit < 8; ++bit) {
      auto badSk = sk;
      badSk[i] ^= static_cast<std::uint8_t>(1U << bit);
      std::array<std::uint8_t, kSharedSecretSize> badSecret{};
      // Returning false is legal here: a flipped bit can push the scalar to >=
      // n.
      if (ecdh->dh(badSk, peerPk, badSecret)) {
        EXPECT_NE(badSecret, sharedSecret)
            << "Shared secret should differ with corrupted sk at byte " << i
            << " bit " << bit;
      }
    }
  }
}

// Test 6: Corruption detection -- bad public key.
// Unlike X25519, every single-bit change to a P-256 point either breaks the
// 0x04 tag or moves the point off the curve, so dh() must reject outright.
TEST(P256Test, CorruptionDetectionBadPublicKey) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  std::array<std::uint8_t, kPrivateKeySize> sk{};
  std::array<std::uint8_t, kPublicKeySize> pk{};
  ASSERT_TRUE(ecdh->generateKeyPair(sk, pk));

  std::array<std::uint8_t, kPrivateKeySize> peerSk{};
  std::array<std::uint8_t, kPublicKeySize> peerPk{};
  ASSERT_TRUE(ecdh->generateKeyPair(peerSk, peerPk));

  std::array<std::uint8_t, kSharedSecretSize> sharedSecret{};
  ASSERT_TRUE(ecdh->dh(sk, peerPk, sharedSecret));

  for (std::size_t i = 0; i < kPublicKeySize; ++i) {
    for (int bit = 0; bit < 8; ++bit) {
      auto badPk = peerPk;
      badPk[i] ^= static_cast<std::uint8_t>(1U << bit);
      std::array<std::uint8_t, kSharedSecretSize> badSecret{};
      EXPECT_FALSE(ecdh->dh(sk, badPk, badSecret))
          << "Corrupted pk at byte " << i << " bit " << bit
          << " should be rejected";
    }
  }
}

// Test 7: Wrong private key size rejected
TEST(P256Test, WrongPrivateKeySizeRejected) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  std::array<std::uint8_t, kPrivateKeySize> validSk{};
  std::array<std::uint8_t, kPublicKeySize> pk{};
  ASSERT_TRUE(ecdh->generateKeyPair(validSk, pk));

  std::array<std::uint8_t, kSharedSecretSize> sharedSecret{};

  for (std::size_t size : {16U, 31U, 33U, 65U}) {
    std::vector<std::uint8_t> sk(size, 0x42);
    EXPECT_FALSE(ecdh->dh(sk, pk, sharedSecret)) << "sk size " << size;
  }
}

// Test 8: Wrong public key size rejected
TEST(P256Test, WrongPublicKeySizeRejected) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  std::array<std::uint8_t, kPrivateKeySize> sk{};
  std::array<std::uint8_t, kPublicKeySize> pk{};
  ASSERT_TRUE(ecdh->generateKeyPair(sk, pk));

  std::array<std::uint8_t, kSharedSecretSize> sharedSecret{};

  for (std::size_t size : {0U, 16U, 32U, 33U, 64U, 66U}) {
    std::vector<std::uint8_t> badPk(size, 0x04);
    EXPECT_FALSE(ecdh->dh(sk, badPk, sharedSecret)) << "pk size " << size;
  }
}

// Test 9: Wrong shared secret buffer size rejected
TEST(P256Test, WrongSharedSecretSizeRejected) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  std::array<std::uint8_t, kPrivateKeySize> sk{};
  std::array<std::uint8_t, kPublicKeySize> pk{};
  ASSERT_TRUE(ecdh->generateKeyPair(sk, pk));

  for (std::size_t size : {16U, 31U, 33U, 65U}) {
    std::vector<std::uint8_t> sharedSecret(size);
    EXPECT_FALSE(ecdh->dh(sk, pk, sharedSecret))
        << "sharedSecret size " << size;
  }
}

// Test 10: publicFromPrivate deterministic
TEST(P256Test, PublicFromPrivateDeterministic) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  std::array<std::uint8_t, kPrivateKeySize> sk{};
  std::array<std::uint8_t, kPublicKeySize> pk{};
  ASSERT_TRUE(ecdh->generateKeyPair(sk, pk));

  std::array<std::uint8_t, kPublicKeySize> pk1{};
  ASSERT_TRUE(ecdh->publicFromPrivate(sk, pk1));

  std::array<std::uint8_t, kPublicKeySize> pk2{};
  ASSERT_TRUE(ecdh->publicFromPrivate(sk, pk2));

  EXPECT_EQ(pk1, pk2);
}

// Test 11: generateKeyPair produces different keys on each call
TEST(P256Test, GenerateKeyPairRandomness) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  std::array<std::uint8_t, kPrivateKeySize> sk1{};
  std::array<std::uint8_t, kPublicKeySize> pk1{};
  ASSERT_TRUE(ecdh->generateKeyPair(sk1, pk1));

  std::array<std::uint8_t, kPrivateKeySize> sk2{};
  std::array<std::uint8_t, kPublicKeySize> pk2{};
  ASSERT_TRUE(ecdh->generateKeyPair(sk2, pk2));

  EXPECT_NE(sk1, sk2);
}

// Test 12: DH is deterministic
TEST(P256Test, DhDeterministic) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  std::array<std::uint8_t, kPrivateKeySize> sk{};
  std::array<std::uint8_t, kPublicKeySize> pk{};
  ASSERT_TRUE(ecdh->generateKeyPair(sk, pk));

  std::array<std::uint8_t, kPrivateKeySize> peerSk{};
  std::array<std::uint8_t, kPublicKeySize> peerPk{};
  ASSERT_TRUE(ecdh->generateKeyPair(peerSk, peerPk));

  std::array<std::uint8_t, kSharedSecretSize> ss1{};
  ASSERT_TRUE(ecdh->dh(sk, peerPk, ss1));

  std::array<std::uint8_t, kSharedSecretSize> ss2{};
  ASSERT_TRUE(ecdh->dh(sk, peerPk, ss2));

  EXPECT_EQ(ss1, ss2);
}

// Test 13: Different keypairs produce different shared secrets
TEST(P256Test, DifferentKeypairsDifferentSecrets) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  std::array<std::uint8_t, kPrivateKeySize> skA{};
  std::array<std::uint8_t, kPublicKeySize> pkA{};
  ASSERT_TRUE(ecdh->generateKeyPair(skA, pkA));

  std::array<std::uint8_t, kPrivateKeySize> skB{};
  std::array<std::uint8_t, kPublicKeySize> pkB{};
  ASSERT_TRUE(ecdh->generateKeyPair(skB, pkB));

  std::array<std::uint8_t, kPrivateKeySize> skC{};
  std::array<std::uint8_t, kPublicKeySize> pkC{};
  ASSERT_TRUE(ecdh->generateKeyPair(skC, pkC));

  std::array<std::uint8_t, kPrivateKeySize> skD{};
  std::array<std::uint8_t, kPublicKeySize> pkD{};
  ASSERT_TRUE(ecdh->generateKeyPair(skD, pkD));

  std::array<std::uint8_t, kSharedSecretSize> ss1{};
  ASSERT_TRUE(ecdh->dh(skA, pkB, ss1));

  std::array<std::uint8_t, kSharedSecretSize> ss2{};
  ASSERT_TRUE(ecdh->dh(skC, pkD, ss2));

  EXPECT_NE(ss1, ss2);
}

// Test 14: publicFromPrivate wrong sizes rejected
TEST(P256Test, PublicFromPrivateWrongSizesRejected) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  std::array<std::uint8_t, kPublicKeySize> pk{};
  for (std::size_t size : {16U, 31U, 33U}) {
    std::vector<std::uint8_t> sk(size, 0x42);
    EXPECT_FALSE(ecdh->publicFromPrivate(sk, pk)) << "sk size " << size;
  }

  std::array<std::uint8_t, kPrivateKeySize> sk{};
  std::array<std::uint8_t, kPublicKeySize> validPk{};
  ASSERT_TRUE(ecdh->generateKeyPair(sk, validPk));

  for (std::size_t size : {32U, 64U, 66U}) {
    std::vector<std::uint8_t> badPk(size);
    EXPECT_FALSE(ecdh->publicFromPrivate(sk, badPk)) << "pk size " << size;
  }
}

// Test 15: NIST CAVP ECCCDH known-answer test, vector A
TEST(P256Test, CavpKnownAnswerA) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  auto sk = hexToBytes(kCavpASk);
  auto peerPk = hexToBytes(kCavpAPeerPk);
  auto expectedSecret = hexToBytes(kCavpASharedSecret);

  std::vector<std::uint8_t> sharedSecret(kSharedSecretSize);
  ASSERT_TRUE(ecdh->dh(sk, peerPk, sharedSecret));
  EXPECT_EQ(sharedSecret, expectedSecret);

  auto expectedPk = hexToBytes(kCavpAPk);
  std::vector<std::uint8_t> pk(kPublicKeySize);
  ASSERT_TRUE(ecdh->publicFromPrivate(sk, pk));
  EXPECT_EQ(pk, expectedPk);
}

// Test 16: NIST CAVP ECCCDH known-answer test, vector B
TEST(P256Test, CavpKnownAnswerB) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  auto sk = hexToBytes(kCavpBSk);
  auto peerPk = hexToBytes(kCavpBPeerPk);
  auto expectedSecret = hexToBytes(kCavpBSharedSecret);

  std::vector<std::uint8_t> sharedSecret(kSharedSecretSize);
  ASSERT_TRUE(ecdh->dh(sk, peerPk, sharedSecret));
  EXPECT_EQ(sharedSecret, expectedSecret);

  auto expectedPk = hexToBytes(kCavpBPk);
  std::vector<std::uint8_t> pk(kPublicKeySize);
  ASSERT_TRUE(ecdh->publicFromPrivate(sk, pk));
  EXPECT_EQ(pk, expectedPk);
}

// Test 17: Public key with a non-0x04 leading byte rejected.
// 0x02/0x03 are the X9.62 compressed tags, 0x06/0x07 the hybrid ones, and 0x00
// is the point-at-infinity octet.
TEST(P256Test, NonUncompressedTagRejected) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  auto sk = hexToBytes(kRfc5903InitiatorSk);
  auto validPk = hexToBytes(kRfc5903ResponderPk);

  std::vector<std::uint8_t> sharedSecret(kSharedSecretSize);
  for (std::uint8_t tag : {0x00, 0x01, 0x02, 0x03, 0x05, 0x06, 0x07, 0xff}) {
    auto badPk = validPk;
    badPk[0] = tag;
    EXPECT_FALSE(ecdh->dh(sk, badPk, sharedSecret))
        << "tag " << static_cast<int>(tag);
  }
}

// Test 18: Public key not on the curve rejected (invalid-curve attack).
// RFC 5903's responder public key with the low bit of Y flipped.
TEST(P256Test, OffCurvePublicKeyRejected) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  auto sk = hexToBytes(kRfc5903InitiatorSk);
  auto offCurvePk = hexToBytes(
      "04"
      "d12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf63"
      "56fbf3ca366cc23e8157854c13c58d6aac23f046ada30f8353e74f33039872aa");

  std::vector<std::uint8_t> sharedSecret(kSharedSecretSize);
  EXPECT_FALSE(ecdh->dh(sk, offCurvePk, sharedSecret));
}

// Test 19: Point at infinity / all-zero public key rejected
TEST(P256Test, InfinityPublicKeyRejected) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  auto sk = hexToBytes(kRfc5903InitiatorSk);
  std::vector<std::uint8_t> sharedSecret(kSharedSecretSize);

  std::vector<std::uint8_t> allZeroPk(kPublicKeySize, 0x00);
  EXPECT_FALSE(ecdh->dh(sk, allZeroPk, sharedSecret));

  std::vector<std::uint8_t> zeroCoordinatePk(kPublicKeySize, 0x00);
  zeroCoordinatePk[0] = 0x04;
  EXPECT_FALSE(ecdh->dh(sk, zeroCoordinatePk, sharedSecret));
}

// Test 20: All-zero private scalar rejected
TEST(P256Test, ZeroPrivateScalarRejected) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  std::vector<std::uint8_t> zeroSk(kPrivateKeySize, 0x00);
  auto peerPk = hexToBytes(kRfc5903ResponderPk);

  std::vector<std::uint8_t> sharedSecret(kSharedSecretSize);
  EXPECT_FALSE(ecdh->dh(zeroSk, peerPk, sharedSecret));

  std::vector<std::uint8_t> pk(kPublicKeySize);
  EXPECT_FALSE(ecdh->publicFromPrivate(zeroSk, pk));
}

// Test 21: Private scalar at or above the group order rejected
TEST(P256Test, OutOfRangePrivateScalarRejected) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  auto peerPk = hexToBytes(kRfc5903ResponderPk);
  std::vector<std::uint8_t> sharedSecret(kSharedSecretSize);
  std::vector<std::uint8_t> pk(kPublicKeySize);

  const std::vector<std::string> outOfRange = {
      kGroupOrder,
      kGroupOrderPlusOne,
      kFieldPrime,
      std::string(2 * kPrivateKeySize, 'f'),
  };
  for (const auto& hex : outOfRange) {
    auto sk = hexToBytes(hex);
    EXPECT_FALSE(ecdh->dh(sk, peerPk, sharedSecret)) << "sk " << hex;
    EXPECT_FALSE(ecdh->publicFromPrivate(sk, pk)) << "sk " << hex;
  }

  auto boundarySk = hexToBytes(kGroupOrderMinusOne);
  EXPECT_TRUE(ecdh->dh(boundarySk, peerPk, sharedSecret));
  EXPECT_TRUE(ecdh->publicFromPrivate(boundarySk, pk));
}

// Test 22: Compressed 33-byte public key rejected
TEST(P256Test, CompressedPublicKeyRejected) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  auto sk = hexToBytes(kRfc5903InitiatorSk);
  std::vector<std::uint8_t> sharedSecret(kSharedSecretSize);

  auto compressedOdd = hexToBytes(
      "03d12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf63");
  EXPECT_FALSE(ecdh->dh(sk, compressedOdd, sharedSecret));

  auto compressedEven = hexToBytes(
      "02700c48f77f56584c5cc632ca65640db91b6bacce3a4df6b42ce7cc838833d287");
  EXPECT_FALSE(ecdh->dh(sk, compressedEven, sharedSecret));
}

// Test 23: Coordinate at or above the field prime rejected.
// X is exactly p, so it reduces to 0, and Y is sqrt(b) mod p, which makes the
// reduced point a genuine curve point.
TEST(P256Test, OutOfRangeCoordinateRejected) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  auto sk = hexToBytes(kRfc5903InitiatorSk);
  auto badPk = hexToBytes(
      "04"
      "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff"
      "66485c780e2f83d72433bd5d84a06bb6541c2af31dae871728bf856a174f93f4");

  std::vector<std::uint8_t> sharedSecret(kSharedSecretSize);
  EXPECT_FALSE(ecdh->dh(sk, badPk, sharedSecret));
}

// Test 24: generateKeyPair output is well formed
TEST(P256Test, GenerateKeyPairWellFormed) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  std::array<std::uint8_t, kPrivateKeySize> sk{};
  std::array<std::uint8_t, kPublicKeySize> pk{};
  ASSERT_TRUE(ecdh->generateKeyPair(sk, pk));

  EXPECT_EQ(pk[0], 0x04);

  std::array<std::uint8_t, kPublicKeySize> derivedPk{};
  ASSERT_TRUE(ecdh->publicFromPrivate(sk, derivedPk));
  EXPECT_EQ(derivedPk, pk);
}

// Test 25: Shared secret with a leading zero byte is left-padded to 32 bytes.
// No RFC 5903 or NIST CAVP P-256 vector produces a Z below 2^248, so this is
// the only case that distinguishes a fixed-width encoding from a minimal one.
// Derived by independent curve arithmetic rather than taken from a standards
// document: the peer public key is 39*G, so both it and Z are reproducible
// from the curve parameters alone.
TEST(P256Test, LeadingZeroSharedSecretIsPadded) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  auto sk = hexToBytes(
      "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
  auto peerPk = hexToBytes(
      "04"
      "22a682f7c3996d4d42014976a179046e547b942dd2d138d4a0c199ddfb2776c4"
      "4f4606b0102223eeb918c9835a54356c979dcc310265b0685347f649cbaa285d");
  auto expectedSecret = hexToBytes(
      "00e96fe3ee46c7209e6de23a9303379f7e3cade25fd26bb304362334adf68bea");

  std::vector<std::uint8_t> sharedSecret(kSharedSecretSize);
  ASSERT_TRUE(ecdh->dh(sk, peerPk, sharedSecret));

  EXPECT_EQ(sharedSecret, expectedSecret);
}

// Test 26: generateKeyPair wrong sizes rejected
TEST(P256Test, GenerateKeyPairWrongSizesRejected) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  std::array<std::uint8_t, kPublicKeySize> pk{};
  for (std::size_t size : {16U, 31U, 33U}) {
    std::vector<std::uint8_t> sk(size);
    EXPECT_FALSE(ecdh->generateKeyPair(sk, pk)) << "sk size " << size;
  }

  std::array<std::uint8_t, kPrivateKeySize> sk{};
  for (std::size_t size : {32U, 64U, 66U}) {
    std::vector<std::uint8_t> badPk(size);
    EXPECT_FALSE(ecdh->generateKeyPair(sk, badPk)) << "pk size " << size;
  }
}

// Test 27: Returning false always leaves the writable outputs zeroed.
// The size-mismatch path is rejected before any curve arithmetic, so it is the
// one most likely to skip the cleanse; a caller reusing a buffer would then get
// a previous shared secret back rather than garbage.
TEST(P256Test, FailureAlwaysCleansesOutputs) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  const std::vector<std::uint8_t> zeroSecret(kSharedSecretSize, 0x00);
  const std::vector<std::uint8_t> zeroPk(kPublicKeySize, 0x00);
  auto sk = hexToBytes(kRfc5903InitiatorSk);
  auto peerPk = hexToBytes(kRfc5903ResponderPk);

  // dh, size mismatch on an input: the output is correctly sized but unused.
  std::vector<std::uint8_t> sharedSecret(kSharedSecretSize, 0xaa);
  std::vector<std::uint8_t> shortPk(64, 0x04);
  EXPECT_FALSE(ecdh->dh(sk, shortPk, sharedSecret));
  EXPECT_EQ(sharedSecret, zeroSecret);

  // dh, rejected input of the correct size: off-curve peer key.
  std::fill(sharedSecret.begin(), sharedSecret.end(), 0xaa);
  auto offCurvePk = hexToBytes(
      "04"
      "d12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf63"
      "56fbf3ca366cc23e8157854c13c58d6aac23f046ada30f8353e74f33039872aa");
  EXPECT_FALSE(ecdh->dh(sk, offCurvePk, sharedSecret));
  EXPECT_EQ(sharedSecret, zeroSecret);

  // publicFromPrivate, size mismatch on the private key.
  std::vector<std::uint8_t> pk(kPublicKeySize, 0xaa);
  std::vector<std::uint8_t> shortSk(31, 0x42);
  EXPECT_FALSE(ecdh->publicFromPrivate(shortSk, pk));
  EXPECT_EQ(pk, zeroPk);

  // publicFromPrivate, rejected scalar of the correct size.
  std::fill(pk.begin(), pk.end(), 0xaa);
  std::vector<std::uint8_t> outOfRangeSk = hexToBytes(kGroupOrder);
  EXPECT_FALSE(ecdh->publicFromPrivate(outOfRangeSk, pk));
  EXPECT_EQ(pk, zeroPk);

  // generateKeyPair cleanses both outputs on a size mismatch.
  std::vector<std::uint8_t> genSk(kPrivateKeySize, 0xaa);
  std::vector<std::uint8_t> shortOutPk(64, 0xaa);
  EXPECT_FALSE(ecdh->generateKeyPair(genSk, shortOutPk));
  EXPECT_EQ(genSk, std::vector<std::uint8_t>(kPrivateKeySize, 0x00));
  EXPECT_EQ(shortOutPk, std::vector<std::uint8_t>(64, 0x00));
}

} // namespace
} // namespace cryptz::primitives::ecdh::p256
