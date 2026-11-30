// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include <gtest/gtest.h>
#include <openssl/evp.h>
#include <openssl/ossl_typ.h>
#include <stddef.h>
#include <stdint.h>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "meta_crypto/osslpp/EvpMdCtx.h"
#include "meta_crypto/osslpp/smartpointers/EvpMdCtx.h"
#include "meta_crypto/util/Hex.h"

namespace meta_crypto::osslpp {
namespace {

struct TestVector {
  const std::string_view message_hex;
  const std::string_view digest_hex;
  const EVP_MD* (*algorithm)();

  std::vector<uint8_t> message() const {
    return hex::toBytes(message_hex);
  }

  std::vector<uint8_t> digest() const {
    return hex::toBytes(digest_hex);
  }
};

std::span<const TestVector> testVectors() {
  static const std::vector<TestVector>* kTestVectors = new std::vector<
      TestVector>(
      {// SHA1 test vectors
       TestVector{
           .message_hex = "",
           .digest_hex = "da39a3ee5e6b4b0d3255bfef95601890afd80709",
           .algorithm = EVP_sha1,
       },
       TestVector{
           .message_hex = "616263",
           .digest_hex = "a9993e364706816aba3e25717850c26c9cd0d89d",
           .algorithm = EVP_sha1,
       },
       // SHA256 test vectors
       TestVector{
           .message_hex = "",
           .digest_hex =
               "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
           .algorithm = EVP_sha256,
       },
       TestVector{
           .message_hex = "616263",
           .digest_hex =
               "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
           .algorithm = EVP_sha256,
       },
       TestVector{
           .message_hex =
               "6162636462636465636465666465666765666768666768696768696a68696a6b696a6b6c6a6b6c6d6b6c6d6e6c6d6e6f6d6e6f706e6f7071",
           .digest_hex =
               "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
           .algorithm = EVP_sha256,
       },
       // SHA512 test vectors
       TestVector{
           .message_hex = "",
           .digest_hex =
               "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
           .algorithm = EVP_sha512,
       },
       TestVector{
           .message_hex = "616263",
           .digest_hex =
               "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
           .algorithm = EVP_sha512,
       },
       // SHA3-256 test vectors
       TestVector{
           .message_hex = "",
           .digest_hex =
               "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
           .algorithm = EVP_sha3_256,
       },
       TestVector{
           .message_hex = "616263",
           .digest_hex =
               "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
           .algorithm = EVP_sha3_256,
       }});
  return *kTestVectors;
}

void expectDigestInitHelperUsesAlgorithm(
    auto init_fn,
    const EVP_MD* (*algorithm)(),
    std::string_view digest_hex) {
  std::vector<uint8_t> message = hex::toBytes("616263");
  std::vector<uint8_t> digest(EVP_MD_size(algorithm()), 0x00);
  uint32_t digest_len = 0;

  auto mdctx = EvpMdCtx();
  ASSERT_TRUE(init_fn(mdctx));
  ASSERT_EQ(mdctx.md(), algorithm());
  ASSERT_TRUE(mdctx.digestUpdate(message));
  ASSERT_TRUE(mdctx.digestFinal(digest, &digest_len));
  ASSERT_EQ(hex::fromBytes(digest), digest_hex);
}

} // namespace

TEST(EvpMdCtxTest, MakeUnique) {
  auto mdctx = EvpMdCtx();
  ASSERT_NE(mdctx.get(), nullptr);
}

TEST(EvpMdCtxTest, FromSmartPtr) {
  UniquePtr<EVP_MD_CTX> ctx = MakeUnique<EVP_MD_CTX>();
  ASSERT_NE(ctx.get(), nullptr);

  auto mdctx = EvpMdCtx(std::move(ctx));
  ASSERT_NE(mdctx.get(), nullptr);
}

TEST(EvpMdCtxTest, BasicDigest) {
  std::string message = "Hello, World!";
  std::span<const uint8_t> message_span(
      reinterpret_cast<const uint8_t*>(message.data()), message.size());

  std::vector<uint8_t> digest(EVP_MD_size(EVP_sha256()), 0x00);
  uint32_t digest_len = 0;

  auto mdctx = EvpMdCtx();
  ASSERT_TRUE(mdctx.digestInitEx(EVP_sha256()));
  ASSERT_TRUE(mdctx.digestUpdate(message_span));
  ASSERT_TRUE(mdctx.digestFinalEx(digest, &digest_len));
  ASSERT_EQ(digest_len, EVP_MD_size(EVP_sha256()));
  ASSERT_EQ(digest.size(), digest_len);
}

TEST(EvpMdCtxTest, DigestInitSha256) {
  std::vector<uint8_t> message = hex::toBytes("616263");
  std::vector<uint8_t> digest(EVP_MD_size(EVP_sha256()), 0x00);
  uint32_t digest_len = 0;

  auto mdctx = EvpMdCtx();
  ASSERT_TRUE(mdctx.digestInitSha256());
  ASSERT_EQ(mdctx.md(), EVP_sha256());
  ASSERT_TRUE(mdctx.digestUpdate(message));
  ASSERT_TRUE(mdctx.digestFinal(digest, &digest_len));
  ASSERT_EQ(
      hex::fromBytes(digest),
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

TEST(EvpMdCtxTest, AlgorithmSpecificDigestInitHelpers) {
  expectDigestInitHelperUsesAlgorithm(
      [](EvpMdCtx& mdctx) { return mdctx.digestInitSha1(); },
      EVP_sha1,
      "a9993e364706816aba3e25717850c26c9cd0d89d");
  expectDigestInitHelperUsesAlgorithm(
      [](EvpMdCtx& mdctx) { return mdctx.digestInitSha256(); },
      EVP_sha256,
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  expectDigestInitHelperUsesAlgorithm(
      [](EvpMdCtx& mdctx) { return mdctx.digestInitSha3_256(); },
      EVP_sha3_256,
      "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
  expectDigestInitHelperUsesAlgorithm(
      [](EvpMdCtx& mdctx) { return mdctx.digestInitSha512(); },
      EVP_sha512,
      "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
  expectDigestInitHelperUsesAlgorithm(
      [](EvpMdCtx& mdctx) { return mdctx.digestInitSha224(); },
      EVP_sha224,
      "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7");
  expectDigestInitHelperUsesAlgorithm(
      [](EvpMdCtx& mdctx) { return mdctx.digestInitSha384(); },
      EVP_sha384,
      "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7");
  expectDigestInitHelperUsesAlgorithm(
      [](EvpMdCtx& mdctx) { return mdctx.digestInitSha512_256(); },
      EVP_sha512_256,
      "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23");
}

TEST(EvpMdCtxTest, TestVectorRaw) {
  auto mdctx = EvpMdCtx();
  ASSERT_NE(mdctx.get(), nullptr);

  for (const TestVector& v : testVectors()) {
    std::vector<uint8_t> message = v.message();
    std::vector<uint8_t> digest(EVP_MD_size(v.algorithm()), 0x00);
    unsigned int digest_len = 0;

    ASSERT_NE(EVP_DigestInit_ex(mdctx.get(), v.algorithm(), nullptr), 0);

    ASSERT_NE(EVP_DigestUpdate(mdctx.get(), message.data(), message.size()), 0);

    ASSERT_NE(EVP_DigestFinal_ex(mdctx.get(), digest.data(), &digest_len), 0);

    ASSERT_EQ(hex::fromBytes(digest), v.digest_hex);
  }
}

TEST(EvpMdCtxTest, TestVectorCall) {
  auto mdctx = EvpMdCtx();
  ASSERT_NE(mdctx.get(), nullptr);

  for (const TestVector& v : testVectors()) {
    std::vector<uint8_t> message = v.message();
    std::vector<uint8_t> digest(EVP_MD_size(v.algorithm()), 0x00);
    unsigned int digest_len = 0;

    ASSERT_NE(mdctx.call(EVP_DigestInit_ex, v.algorithm(), nullptr), 0);

    ASSERT_NE(mdctx.call(EVP_DigestUpdate, message.data(), message.size()), 0);

    ASSERT_NE(mdctx.call(EVP_DigestFinal_ex, digest.data(), &digest_len), 0);

    ASSERT_EQ(hex::fromBytes(digest), v.digest_hex);
  }
}

TEST(EvpMdCtxTest, TestVectorErgonomic) {
  for (const TestVector& v : testVectors()) {
    std::vector<uint8_t> message = v.message();
    std::vector<uint8_t> expected_digest = v.digest();

    std::vector<uint8_t> digest(EVP_MD_size(v.algorithm()), 0x00);
    uint32_t digest_len = 0;

    auto mdctx = EvpMdCtx();
    ASSERT_TRUE(mdctx.digestInitEx(v.algorithm()));
    ASSERT_TRUE(mdctx.digestUpdate(message));
    ASSERT_TRUE(mdctx.digestFinalEx(digest, &digest_len));

    ASSERT_EQ(hex::fromBytes(digest), v.digest_hex);
  }
}

TEST(EvpMdCtxTest, Reset) {
  std::string message = "Test message";
  std::span<const uint8_t> message_span(
      reinterpret_cast<const uint8_t*>(message.data()), message.size());

  std::vector<uint8_t> digest1(EVP_MD_size(EVP_sha256()), 0x00);
  std::vector<uint8_t> digest2(EVP_MD_size(EVP_sha256()), 0x00);
  uint32_t digest_len = 0;

  auto mdctx = EvpMdCtx();

  // First digest
  ASSERT_TRUE(mdctx.digestInitEx(EVP_sha256()));
  ASSERT_TRUE(mdctx.digestUpdate(message_span));
  ASSERT_TRUE(mdctx.digestFinalEx(digest1, &digest_len));

  // Reset and compute again
  ASSERT_TRUE(mdctx.reset());
  ASSERT_TRUE(mdctx.digestInitEx(EVP_sha256()));
  ASSERT_TRUE(mdctx.digestUpdate(message_span));
  ASSERT_TRUE(mdctx.digestFinalEx(digest2, &digest_len));

  ASSERT_EQ(digest1, digest2);
}

TEST(EvpMdCtxTest, Copy) {
  std::string message = "Test message";
  std::span<const uint8_t> message_span(
      reinterpret_cast<const uint8_t*>(message.data()), message.size());

  std::vector<uint8_t> digest1(EVP_MD_size(EVP_sha256()), 0x00);
  std::vector<uint8_t> digest2(EVP_MD_size(EVP_sha256()), 0x00);
  uint32_t digest_len = 0;

  auto mdctx1 = EvpMdCtx();
  ASSERT_TRUE(mdctx1.digestInitEx(EVP_sha256()));
  ASSERT_TRUE(mdctx1.digestUpdate(message_span));

  // Copy the context
  auto mdctx2 = mdctx1.copy();
  ASSERT_NE(mdctx2.get(), nullptr);

  // Finalize both
  ASSERT_TRUE(mdctx1.digestFinalEx(digest1, &digest_len));
  ASSERT_TRUE(mdctx2.digestFinalEx(digest2, &digest_len));

  ASSERT_EQ(digest1, digest2);
}

TEST(EvpMdCtxTest, GetMd) {
  auto mdctx = EvpMdCtx();
  ASSERT_TRUE(mdctx.digestInitEx(EVP_sha256()));

  const EVP_MD* md = mdctx.md();
  ASSERT_NE(md, nullptr);
  ASSERT_EQ(md, EVP_sha256());
}

TEST(EvpMdCtxTest, ConvertionFrom) {
  EvpMdCtx mdctx;
  ASSERT_NE(mdctx.get(), nullptr);

  std::unique_ptr<EVP_MD_CTX, decltype([](EVP_MD_CTX* ptr) {
                    EVP_MD_CTX_free(ptr);
                  })>
      md_ctx = std::move(mdctx);

  for (const TestVector& v : testVectors()) {
    std::vector<uint8_t> message = v.message();
    std::vector<uint8_t> digest(EVP_MD_size(v.algorithm()), 0x00);
    unsigned int digest_len = 0;

    ASSERT_NE(EVP_DigestInit_ex(md_ctx.get(), v.algorithm(), nullptr), 0);

    ASSERT_NE(
        EVP_DigestUpdate(md_ctx.get(), message.data(), message.size()), 0);

    ASSERT_NE(EVP_DigestFinal_ex(md_ctx.get(), digest.data(), &digest_len), 0);

    ASSERT_EQ(hex::fromBytes(digest), v.digest_hex);
  }
}

TEST(EvpMdCtxTest, ConvertionTo) {
  std::unique_ptr<EVP_MD_CTX, decltype([](EVP_MD_CTX* ptr) {
                    EVP_MD_CTX_free(ptr);
                  })>
      md_ctx(EVP_MD_CTX_new());
  EvpMdCtx mdctx(std::move(md_ctx));
  ASSERT_NE(mdctx.get(), nullptr);

  for (const TestVector& v : testVectors()) {
    std::vector<uint8_t> message = v.message();
    std::vector<uint8_t> digest(EVP_MD_size(v.algorithm()), 0x00);
    uint32_t digest_len = 0;

    ASSERT_TRUE(mdctx.digestInitEx(v.algorithm()));
    ASSERT_TRUE(mdctx.digestUpdate(message));
    ASSERT_TRUE(mdctx.digestFinalEx(digest, &digest_len));

    ASSERT_EQ(hex::fromBytes(digest), v.digest_hex);
  }
}

TEST(EvpMdCtxTest, OperatorBool) {
  EvpMdCtx validCtx;
  ASSERT_TRUE(static_cast<bool>(validCtx));

  EvpMdCtx nullCtx(nullptr);
  ASSERT_FALSE(static_cast<bool>(nullCtx));
}

TEST(EvpMdCtxTest, OperatorEqualNullptr) {
  EvpMdCtx validCtx;
  ASSERT_FALSE(validCtx == nullptr);

  EvpMdCtx nullCtx(nullptr);
  ASSERT_TRUE(nullCtx == nullptr);
}

TEST(EvpMdCtxTest, OperatorNotEqualNullptr) {
  EvpMdCtx validCtx;
  ASSERT_TRUE(validCtx != nullptr);

  EvpMdCtx nullCtx(nullptr);
  ASSERT_FALSE(nullCtx != nullptr);
}

TEST(EvpMdCtxTest, Release) {
  EvpMdCtx mdctx;
  ASSERT_NE(mdctx.get(), nullptr);

  EVP_MD_CTX* raw = mdctx.release();
  ASSERT_NE(raw, nullptr);
  ASSERT_EQ(mdctx.get(), nullptr);

  // Clean up the raw pointer
  EVP_MD_CTX_free(raw);
}

TEST(EvpMdCtxTest, SignInitUpdateFinal) {
  // Test signInit, signUpdate using SHA256
  auto mdctx = EvpMdCtx();
  ASSERT_TRUE(mdctx.signInit(EVP_sha256()));

  std::string message = "Test message";
  std::span<const uint8_t> message_span(
      reinterpret_cast<const uint8_t*>(message.data()), message.size());
  ASSERT_TRUE(mdctx.signUpdate(message_span));

  // Note: signFinal requires a key, so we just test init/update here
  // The actual signing functionality is tested in integration tests
}

TEST(EvpMdCtxTest, VerifyInitUpdate) {
  // Test verifyInit, verifyUpdate using SHA256
  auto mdctx = EvpMdCtx();
  ASSERT_TRUE(mdctx.verifyInit(EVP_sha256()));

  std::string message = "Test message";
  std::span<const uint8_t> message_span(
      reinterpret_cast<const uint8_t*>(message.data()), message.size());
  ASSERT_TRUE(mdctx.verifyUpdate(message_span));

  // Note: verifyFinal requires a key and signature, so we just test init/update
  // here The actual verification functionality is tested in integration tests
}

TEST(EvpMdCtxTest, DigestSignUpdateDigestVerifyUpdate) {
  // Test that digestSignUpdate and digestVerifyUpdate work correctly
  // These are aliases for digestUpdate in OpenSSL
  auto mdctx = EvpMdCtx();
  ASSERT_TRUE(mdctx.digestInitEx(EVP_sha256()));

  std::string message = "Test message";
  std::span<const uint8_t> message_span(
      reinterpret_cast<const uint8_t*>(message.data()), message.size());

  // digestSignUpdate should work as digestUpdate
  ASSERT_TRUE(mdctx.digestSignUpdate(message_span));

  std::vector<uint8_t> digest1(EVP_MD_size(EVP_sha256()), 0x00);
  uint32_t digest_len = 0;
  ASSERT_TRUE(mdctx.digestFinalEx(digest1, &digest_len));

  // Reset and try with digestVerifyUpdate
  ASSERT_TRUE(mdctx.reset());
  ASSERT_TRUE(mdctx.digestInitEx(EVP_sha256()));
  ASSERT_TRUE(mdctx.digestVerifyUpdate(message_span));

  std::vector<uint8_t> digest2(EVP_MD_size(EVP_sha256()), 0x00);
  ASSERT_TRUE(mdctx.digestFinalEx(digest2, &digest_len));

  // Both should produce the same result
  ASSERT_EQ(digest1, digest2);
}

} // namespace meta_crypto::osslpp
