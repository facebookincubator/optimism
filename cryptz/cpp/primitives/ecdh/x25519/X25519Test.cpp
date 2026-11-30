// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/primitives/ecdh/x25519/X25519.h"

#include <array>
#include <cstdint>
#include <vector>

#include <gtest/gtest.h>

namespace cryptz::primitives::ecdh::x25519 {
namespace {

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
TEST(X25519Test, BasicRoundTrip) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  std::array<std::uint8_t, 32> aliceSk{};
  std::array<std::uint8_t, 32> alicePk{};
  ASSERT_TRUE(ecdh->generateKeyPair(aliceSk, alicePk));

  std::array<std::uint8_t, 32> bobSk{};
  std::array<std::uint8_t, 32> bobPk{};
  ASSERT_TRUE(ecdh->generateKeyPair(bobSk, bobPk));

  std::array<std::uint8_t, 32> sharedSecret1{};
  ASSERT_TRUE(ecdh->dh(aliceSk, bobPk, sharedSecret1));

  std::array<std::uint8_t, 32> sharedSecret2{};
  ASSERT_TRUE(ecdh->dh(bobSk, alicePk, sharedSecret2));

  EXPECT_EQ(sharedSecret1, sharedSecret2);
}

// Test 2: RFC 7748 Section 6.1 -- Alice DH with Bob's public key
TEST(X25519Test, Rfc7748AliceDh) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  auto aliceSk = hexToBytes(
      "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
  auto bobPk = hexToBytes(
      "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
  auto expectedSecret = hexToBytes(
      "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

  std::vector<std::uint8_t> sharedSecret(32);
  ASSERT_TRUE(ecdh->dh(aliceSk, bobPk, sharedSecret));

  EXPECT_EQ(sharedSecret, expectedSecret);
}

// Test 3: RFC 7748 Section 6.1 -- Bob DH with Alice's public key
TEST(X25519Test, Rfc7748BobDh) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  auto bobSk = hexToBytes(
      "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
  auto alicePk = hexToBytes(
      "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
  auto expectedSecret = hexToBytes(
      "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

  std::vector<std::uint8_t> sharedSecret(32);
  ASSERT_TRUE(ecdh->dh(bobSk, alicePk, sharedSecret));

  EXPECT_EQ(sharedSecret, expectedSecret);
}

// Test 4: RFC 7748 Section 6.1 -- publicFromPrivate matches expected
TEST(X25519Test, Rfc7748PublicFromPrivate) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  auto aliceSk = hexToBytes(
      "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
  auto expectedAlicePk = hexToBytes(
      "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");

  std::vector<std::uint8_t> alicePk(32);
  ASSERT_TRUE(ecdh->publicFromPrivate(aliceSk, alicePk));
  EXPECT_EQ(alicePk, expectedAlicePk);

  auto bobSk = hexToBytes(
      "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
  auto expectedBobPk = hexToBytes(
      "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");

  std::vector<std::uint8_t> bobPk(32);
  ASSERT_TRUE(ecdh->publicFromPrivate(bobSk, bobPk));
  EXPECT_EQ(bobPk, expectedBobPk);
}

// Test 5: Corruption detection -- bad private key
// X25519 clamps private keys: bits 0-2 of byte 0 are cleared and bit 6 of
// byte 31 is set, bit 7 of byte 31 is cleared. Flipping clamped bits won't
// change the effective scalar, so we only flip unclamped bits.
TEST(X25519Test, CorruptionDetectionBadPrivateKey) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  std::array<std::uint8_t, 32> sk{};
  std::array<std::uint8_t, 32> pk{};
  ASSERT_TRUE(ecdh->generateKeyPair(sk, pk));

  std::array<std::uint8_t, 32> peerSk{};
  std::array<std::uint8_t, 32> peerPk{};
  ASSERT_TRUE(ecdh->generateKeyPair(peerSk, peerPk));

  std::array<std::uint8_t, 32> sharedSecret{};
  ASSERT_TRUE(ecdh->dh(sk, peerPk, sharedSecret));

  // Flip bit 3 (0x08) in bytes 1-30 (avoiding clamped byte 0 and byte 31)
  for (std::size_t i = 1; i < 31; ++i) {
    auto badSk = sk;
    badSk[i] ^= 0x08;
    std::array<std::uint8_t, 32> badSecret{};
    ASSERT_TRUE(ecdh->dh(badSk, peerPk, badSecret));
    EXPECT_NE(badSecret, sharedSecret)
        << "Shared secret should differ with corrupted sk at byte " << i;
  }
}

// Test 6: Corruption detection -- bad public key
TEST(X25519Test, CorruptionDetectionBadPublicKey) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  std::array<std::uint8_t, 32> sk{};
  std::array<std::uint8_t, 32> pk{};
  ASSERT_TRUE(ecdh->generateKeyPair(sk, pk));

  std::array<std::uint8_t, 32> sharedSecret{};
  ASSERT_TRUE(ecdh->dh(sk, pk, sharedSecret));

  for (std::size_t i = 0; i < 32; ++i) {
    auto badPk = pk;
    badPk[i] ^= 0x01;
    std::array<std::uint8_t, 32> badSecret{};
    if (ecdh->dh(sk, badPk, badSecret)) {
      EXPECT_NE(badSecret, sharedSecret)
          << "Shared secret should differ with corrupted pk at byte " << i;
    }
  }
}

// Test 7: Wrong private key size rejected
TEST(X25519Test, WrongPrivateKeySizeRejected) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  std::array<std::uint8_t, 32> pk{};
  std::array<std::uint8_t, 32> sharedSecret{};

  // Use a valid public key
  std::array<std::uint8_t, 32> validSk{};
  ASSERT_TRUE(ecdh->generateKeyPair(validSk, pk));

  std::vector<std::uint8_t> sk16(16, 0x42);
  EXPECT_FALSE(ecdh->dh(sk16, pk, sharedSecret));

  std::vector<std::uint8_t> sk31(31, 0x42);
  EXPECT_FALSE(ecdh->dh(sk31, pk, sharedSecret));

  std::vector<std::uint8_t> sk33(33, 0x42);
  EXPECT_FALSE(ecdh->dh(sk33, pk, sharedSecret));
}

// Test 8: Wrong public key size rejected
TEST(X25519Test, WrongPublicKeySizeRejected) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  std::array<std::uint8_t, 32> sk{};
  std::array<std::uint8_t, 32> pk{};
  ASSERT_TRUE(ecdh->generateKeyPair(sk, pk));

  std::array<std::uint8_t, 32> sharedSecret{};

  std::vector<std::uint8_t> pk16(16, 0x42);
  EXPECT_FALSE(ecdh->dh(sk, pk16, sharedSecret));

  std::vector<std::uint8_t> pk31(31, 0x42);
  EXPECT_FALSE(ecdh->dh(sk, pk31, sharedSecret));

  std::vector<std::uint8_t> pk33(33, 0x42);
  EXPECT_FALSE(ecdh->dh(sk, pk33, sharedSecret));
}

// Test 9: Wrong shared secret buffer size rejected
TEST(X25519Test, WrongSharedSecretSizeRejected) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  std::array<std::uint8_t, 32> sk{};
  std::array<std::uint8_t, 32> pk{};
  ASSERT_TRUE(ecdh->generateKeyPair(sk, pk));

  std::vector<std::uint8_t> ss16(16);
  EXPECT_FALSE(ecdh->dh(sk, pk, ss16));

  std::vector<std::uint8_t> ss31(31);
  EXPECT_FALSE(ecdh->dh(sk, pk, ss31));

  std::vector<std::uint8_t> ss33(33);
  EXPECT_FALSE(ecdh->dh(sk, pk, ss33));
}

// Test 10: publicFromPrivate deterministic
TEST(X25519Test, PublicFromPrivateDeterministic) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  std::array<std::uint8_t, 32> sk{};
  std::array<std::uint8_t, 32> pk{};
  ASSERT_TRUE(ecdh->generateKeyPair(sk, pk));

  std::array<std::uint8_t, 32> pk1{};
  ASSERT_TRUE(ecdh->publicFromPrivate(sk, pk1));

  std::array<std::uint8_t, 32> pk2{};
  ASSERT_TRUE(ecdh->publicFromPrivate(sk, pk2));

  EXPECT_EQ(pk1, pk2);
}

// Test 11: generateKeyPair produces different keys on each call
TEST(X25519Test, GenerateKeyPairRandomness) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  std::array<std::uint8_t, 32> sk1{};
  std::array<std::uint8_t, 32> pk1{};
  ASSERT_TRUE(ecdh->generateKeyPair(sk1, pk1));

  std::array<std::uint8_t, 32> sk2{};
  std::array<std::uint8_t, 32> pk2{};
  ASSERT_TRUE(ecdh->generateKeyPair(sk2, pk2));

  EXPECT_NE(sk1, sk2);
}

// Test 12: DH is deterministic
TEST(X25519Test, DhDeterministic) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  std::array<std::uint8_t, 32> sk{};
  std::array<std::uint8_t, 32> pk{};
  ASSERT_TRUE(ecdh->generateKeyPair(sk, pk));

  // Generate a peer key pair to DH against
  std::array<std::uint8_t, 32> peerSk{};
  std::array<std::uint8_t, 32> peerPk{};
  ASSERT_TRUE(ecdh->generateKeyPair(peerSk, peerPk));

  std::array<std::uint8_t, 32> ss1{};
  ASSERT_TRUE(ecdh->dh(sk, peerPk, ss1));

  std::array<std::uint8_t, 32> ss2{};
  ASSERT_TRUE(ecdh->dh(sk, peerPk, ss2));

  EXPECT_EQ(ss1, ss2);
}

// Test 13: Different keypairs produce different shared secrets
TEST(X25519Test, DifferentKeypairsDifferentSecrets) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  std::array<std::uint8_t, 32> skA{};
  std::array<std::uint8_t, 32> pkA{};
  ASSERT_TRUE(ecdh->generateKeyPair(skA, pkA));

  std::array<std::uint8_t, 32> skB{};
  std::array<std::uint8_t, 32> pkB{};
  ASSERT_TRUE(ecdh->generateKeyPair(skB, pkB));

  std::array<std::uint8_t, 32> skC{};
  std::array<std::uint8_t, 32> pkC{};
  ASSERT_TRUE(ecdh->generateKeyPair(skC, pkC));

  std::array<std::uint8_t, 32> skD{};
  std::array<std::uint8_t, 32> pkD{};
  ASSERT_TRUE(ecdh->generateKeyPair(skD, pkD));

  std::array<std::uint8_t, 32> ss1{};
  ASSERT_TRUE(ecdh->dh(skA, pkB, ss1));

  std::array<std::uint8_t, 32> ss2{};
  ASSERT_TRUE(ecdh->dh(skC, pkD, ss2));

  EXPECT_NE(ss1, ss2);
}

// Test 14: publicFromPrivate wrong sizes rejected
TEST(X25519Test, PublicFromPrivateWrongSizesRejected) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  // Wrong sk sizes
  std::array<std::uint8_t, 32> pk{};

  std::vector<std::uint8_t> sk16(16, 0x42);
  EXPECT_FALSE(ecdh->publicFromPrivate(sk16, pk));

  std::vector<std::uint8_t> sk31(31, 0x42);
  EXPECT_FALSE(ecdh->publicFromPrivate(sk31, pk));

  std::vector<std::uint8_t> sk33(33, 0x42);
  EXPECT_FALSE(ecdh->publicFromPrivate(sk33, pk));

  // Wrong pk sizes
  std::array<std::uint8_t, 32> sk{};
  std::array<std::uint8_t, 32> validPk{};
  ASSERT_TRUE(ecdh->generateKeyPair(sk, validPk));

  std::vector<std::uint8_t> pk16(16);
  EXPECT_FALSE(ecdh->publicFromPrivate(sk, pk16));

  std::vector<std::uint8_t> pk31(31);
  EXPECT_FALSE(ecdh->publicFromPrivate(sk, pk31));

  std::vector<std::uint8_t> pk33(33);
  EXPECT_FALSE(ecdh->publicFromPrivate(sk, pk33));
}

// CRYPTZ-001: low-order point tests (contributory-behavior check).
// GATED: pending owner decision. These tests verify the draft fix rejects
// all-zero shared secrets produced by low-order public keys.

TEST(X25519Test, AllZeroPublicKeyRejected) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  std::array<std::uint8_t, 32> sk{};
  std::array<std::uint8_t, 32> pk{};
  ASSERT_TRUE(ecdh->generateKeyPair(sk, pk));

  // All-zero public key (the zero point, order 1)
  std::array<std::uint8_t, 32> zeroPk{};
  std::array<std::uint8_t, 32> sharedSecret{};
  EXPECT_FALSE(ecdh->dh(sk, zeroPk, sharedSecret));
}

TEST(X25519Test, LowOrderPointRejected) {
  auto ecdh = make();
  ASSERT_NE(ecdh, nullptr);

  std::array<std::uint8_t, 32> sk{};
  std::array<std::uint8_t, 32> pk{};
  ASSERT_TRUE(ecdh->generateKeyPair(sk, pk));

  // Point of order 8 on the twist: p - 1 = 2^255 - 20
  auto lowOrder = hexToBytes(
      "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");

  std::array<std::uint8_t, 32> sharedSecret{};
  EXPECT_FALSE(ecdh->dh(sk, lowOrder, sharedSecret));
}

} // namespace
} // namespace cryptz::primitives::ecdh::x25519
