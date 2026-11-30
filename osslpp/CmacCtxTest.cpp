// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include <gtest/gtest.h>
#include <openssl/cmac.h>
#include <stdint.h>
#include <memory>

#include "meta_crypto/osslpp/CmacCtx.h"
#include "meta_crypto/osslpp/smartpointers/CmacCtx.h"
#include "meta_crypto/util/Hex.h"

namespace meta_crypto::osslpp {
namespace {

struct TestVector {
  const std::string_view key_hex;
  const std::string_view message_hex;
  const std::string_view tag_hex;

  [[maybe_unused]]
  std::vector<uint8_t> key() const {
    return hex::toBytes(key_hex);
  }

  [[maybe_unused]]
  std::vector<uint8_t> message() const {
    return hex::toBytes(message_hex);
  }
  [[maybe_unused]]
  std::vector<uint8_t> tag() const {
    return hex::toBytes(tag_hex);
  }
};

std::span<const TestVector> testVectors() {
  static const std::vector<TestVector>* kTestVectors =
      new std::vector<TestVector>(
          {// RFC 4493 Test Vector #1: Empty message (0 bytes)
           TestVector{
               .key_hex = "2b7e151628aed2a6abf7158809cf4f3c",
               .message_hex = "",
               .tag_hex = "bb1d6929e95937287fa37d129b756746",
           },
           // RFC 4493 Test Vector #2: Single 16-byte block
           TestVector{
               .key_hex = "2b7e151628aed2a6abf7158809cf4f3c",
               .message_hex = "6bc1bee22e409f96e93d7e117393172a",
               .tag_hex = "070a16b46b4d4144f79bdd9dd04a287c",
           },
           // RFC 4493 Test Vector #3: 40-byte message (2.5 blocks)
           TestVector{
               .key_hex = "2b7e151628aed2a6abf7158809cf4f3c",
               .message_hex = "6bc1bee22e409f96e93d7e117393172a"
                              "ae2d8a571e03ac9c9eb76fac45af8e51"
                              "30c81c46a35ce411",
               .tag_hex = "dfa66747de9ae63030ca32611497c827",
           },
           // RFC 4493 Test Vector #4: 64-byte message (4 blocks)
           TestVector{
               .key_hex = "2b7e151628aed2a6abf7158809cf4f3c",
               .message_hex = "6bc1bee22e409f96e93d7e117393172a"
                              "ae2d8a571e03ac9c9eb76fac45af8e51"
                              "30c81c46a35ce411e5fbc1191a0a52ef"
                              "f69f2445df4f9b17ad2b417be66c3710",
               .tag_hex = "51f0bebf7e3b9d92fc49741779363cfe",
           }});
  return *kTestVectors;
}

TEST(CmacCtxTest, MakeUnique) {
  auto cmac = CmacCtx();
}

TEST(CmacCtxTest, FromSmartPtr) {
  UniquePtr<CMAC_CTX> ctx = MakeUnique<CMAC_CTX>();
  ASSERT_NE(ctx.get(), nullptr);

  auto cmac = CmacCtx(std::move(ctx));
}

TEST(CmacCtxTest, TestVectorRaw) {
  auto cmac = CmacCtx();
  ASSERT_NE(cmac.get(), nullptr);

  for (const TestVector& v : testVectors()) {
    std::vector<uint8_t> key = v.key();
    std::vector<uint8_t> message = v.message();

    std::vector<uint8_t> tag(v.tag_hex.size() / 2, 0x42);
    ASSERT_NE(
        CMAC_Init(
            cmac.get(), key.data(), key.size(), EVP_aes_128_cbc(), nullptr),
        0);
    ASSERT_NE(CMAC_Update(cmac.get(), message.data(), message.size()), 0);
    size_t tag_out_size = tag.size();
    ASSERT_NE(CMAC_Final(cmac.get(), tag.data(), &tag_out_size), 0);
    ASSERT_LE(tag_out_size, tag.size());
    tag.resize(tag_out_size);
    ASSERT_NE(tag.size(), 0);
    ASSERT_EQ(hex::fromBytes(tag), v.tag_hex);
  }
}

TEST(CmacCtxTest, TestVectorCall) {
  auto cmac = CmacCtx();
  ASSERT_NE(cmac.get(), nullptr);

  for (const TestVector& v : testVectors()) {
    std::vector<uint8_t> key = v.key();
    std::vector<uint8_t> message = v.message();

    std::vector<uint8_t> tag(v.tag_hex.size() / 2, 0x42);
    ASSERT_NE(
        cmac.call(
            CMAC_Init, key.data(), key.size(), EVP_aes_128_cbc(), nullptr),
        0);
    ASSERT_NE(cmac.call(CMAC_Update, message.data(), message.size()), 0);
    size_t tag_out_size = tag.size();
    ASSERT_NE(cmac.call(CMAC_Final, tag.data(), &tag_out_size), 0);
    ASSERT_LE(tag_out_size, tag.size());
    tag.resize(tag_out_size);
    ASSERT_NE(tag.size(), 0);
    ASSERT_EQ(hex::fromBytes(tag), v.tag_hex);
  }
}

TEST(CmacCtxTest, TestVectorErgonomic) {
  auto cmac = CmacCtx();
  ASSERT_NE(cmac.get(), nullptr);

  for (const TestVector& v : testVectors()) {
    std::vector<uint8_t> key = v.key();
    std::vector<uint8_t> message = v.message();

    std::vector<uint8_t> tag(v.tag_hex.size() / 2, 0x42);
    ASSERT_NE(tag.size(), 0);
    ASSERT_TRUE(cmac.initAes128Cbc(key));
    ASSERT_TRUE(cmac.update(message));
    size_t tag_out_size = tag.size();
    ASSERT_TRUE(cmac.final_(tag, &tag_out_size));
    ASSERT_LE(tag_out_size, tag.size());
    tag.resize(tag_out_size);
    ASSERT_NE(tag.size(), 0);
    ASSERT_EQ(hex::fromBytes(tag), v.tag_hex);
  }
}

TEST(CmacCtxTest, ConvertionFrom) {
  CmacCtx cmac;
  ASSERT_NE(cmac.get(), nullptr);

  std::unique_ptr<CMAC_CTX, decltype([](CMAC_CTX* ptr) { CMAC_CTX_free(ptr); })>
      cmac_ctx = std::move(cmac);
  for (const TestVector& v : testVectors()) {
    std::vector<uint8_t> key = v.key();
    std::vector<uint8_t> message = v.message();

    std::vector<uint8_t> tag(v.tag_hex.size() / 2, 0x42);
    ASSERT_NE(
        CMAC_Init(
            cmac_ctx.get(), key.data(), key.size(), EVP_aes_128_cbc(), nullptr),
        0);
    ASSERT_NE(CMAC_Update(cmac_ctx.get(), message.data(), message.size()), 0);
    size_t tag_out_size = tag.size();
    ASSERT_NE(CMAC_Final(cmac_ctx.get(), tag.data(), &tag_out_size), 0);
    ASSERT_LE(tag_out_size, tag.size());
    tag.resize(tag_out_size);
    ASSERT_NE(tag.size(), 0);
    ASSERT_EQ(hex::fromBytes(tag), v.tag_hex);
  }
}

TEST(CmacCtxTest, ConvertionTo) {
  std::unique_ptr<CMAC_CTX, decltype([](CMAC_CTX* ptr) { CMAC_CTX_free(ptr); })>
      cmac_ctx(CMAC_CTX_new());
  CmacCtx cmac(std::move(cmac_ctx));
  ASSERT_NE(cmac.get(), nullptr);

  for (const TestVector& v : testVectors()) {
    std::vector<uint8_t> key = v.key();
    std::vector<uint8_t> message = v.message();

    std::vector<uint8_t> tag(v.tag_hex.size() / 2, 0x42);
    ASSERT_NE(tag.size(), 0);
    ASSERT_TRUE(cmac.initAes128Cbc(key));
    ASSERT_TRUE(cmac.update(message));
    size_t tag_out_size = tag.size();
    ASSERT_TRUE(cmac.final_(tag, &tag_out_size));
    ASSERT_LE(tag_out_size, tag.size());
    tag.resize(tag_out_size);
    ASSERT_NE(tag.size(), 0);
    ASSERT_EQ(hex::fromBytes(tag), v.tag_hex);
  }
}

} // namespace
} // namespace meta_crypto::osslpp
