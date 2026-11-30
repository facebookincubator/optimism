// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include <gtest/gtest.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/ossl_typ.h>
#include <stddef.h>
#include <stdint.h>
#include <memory>
#include <span>
#include <string_view>
#include <vector>

#include "meta_crypto/osslpp/HmacCtx.h"
#include "meta_crypto/osslpp/smartpointers/HmacCtx.h"
#include "meta_crypto/util/Hex.h"

namespace meta_crypto::osslpp {
namespace {

struct TestVector {
  const std::string_view key_hex;
  const std::string_view data_hex;
  const std::string_view mac_hex;
  const EVP_MD* (*md_func)();

  std::vector<uint8_t> key() const {
    return hex::toBytes(key_hex);
  }

  std::vector<uint8_t> data() const {
    return hex::toBytes(data_hex);
  }

  std::vector<uint8_t> mac() const {
    return hex::toBytes(mac_hex);
  }
};

std::span<const TestVector> testVectors() {
  static const std::vector<TestVector>* kTestVectors = new std::vector<
      TestVector>(
      {// Test Vector #1: HMAC-SHA256 (RFC 4231 Test Case 1)
       TestVector{
           .key_hex = "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
           .data_hex = "4869205468657265",
           .mac_hex =
               "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
           .md_func = EVP_sha256,
       },
       // Test Vector #2: HMAC-SHA256 (RFC 4231 Test Case 2)
       TestVector{
           .key_hex = "4a656665",
           .data_hex = "7768617420646f2079612077616e7420666f72206e6f"
                       "7468696e673f",
           .mac_hex =
               "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
           .md_func = EVP_sha256,
       },
       // Test Vector #3: HMAC-SHA256 (RFC 4231 Test Case 3)
       TestVector{
           .key_hex = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                      "aaaaaaaa",
           .data_hex = "dddddddddddddddddddddddddddddddd"
                       "dddddddddddddddddddddddddddddddd"
                       "dddddddddddddddddddddddddddddddd"
                       "dddd",
           .mac_hex =
               "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
           .md_func = EVP_sha256,
       },
       // Test Vector #4: HMAC-SHA512 (RFC 4231 Test Case 1)
       TestVector{
           .key_hex = "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
           .data_hex = "4869205468657265",
           .mac_hex = "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2"
                      "787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3"
                      "f4e4be9d914eeb61f1702e696c203a126854",
           .md_func = EVP_sha512,
       },
       // Test Vector #5: HMAC-SHA1 (RFC 2202 Test Case 1)
       TestVector{
           .key_hex = "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
           .data_hex = "4869205468657265",
           .mac_hex = "b617318655057264e28bc0b6fb378c8ef146be00",
           .md_func = EVP_sha1,
       }});
  return *kTestVectors;
}

} // namespace

TEST(HmacCtxTest, MakeUnique) {
  auto hmac = HmacCtx();
  ASSERT_NE(hmac.get(), nullptr);
}

TEST(HmacCtxTest, FromSmartPtr) {
  UniquePtr<HMAC_CTX> ctx = MakeUnique<HMAC_CTX>();
  ASSERT_NE(ctx.get(), nullptr);

  auto hmac = HmacCtx(std::move(ctx));
  ASSERT_NE(hmac.get(), nullptr);
}

TEST(HmacCtxTest, TestVectorRaw) {
  auto hmac = HmacCtx();
  ASSERT_NE(hmac.get(), nullptr);

  for (const TestVector& v : testVectors()) {
    std::vector<uint8_t> key = v.key();
    std::vector<uint8_t> data = v.data();
    std::vector<uint8_t> expected_mac = v.mac();

    std::vector<uint8_t> mac(expected_mac.size(), 0x00);
    unsigned int mac_size = 0;

    ASSERT_NE(
        HMAC_Init(
            hmac.get(), key.data(), static_cast<int>(key.size()), v.md_func()),
        0);

    ASSERT_NE(HMAC_Update(hmac.get(), data.data(), data.size()), 0);

    ASSERT_NE(HMAC_Final(hmac.get(), mac.data(), &mac_size), 0);
    ASSERT_EQ(mac_size, expected_mac.size());

    ASSERT_EQ(hex::fromBytes(mac), v.mac_hex);
  }
}

TEST(HmacCtxTest, TestVectorCall) {
  auto hmac = HmacCtx();
  ASSERT_NE(hmac.get(), nullptr);

  for (const TestVector& v : testVectors()) {
    std::vector<uint8_t> key = v.key();
    std::vector<uint8_t> data = v.data();
    std::vector<uint8_t> expected_mac = v.mac();

    std::vector<uint8_t> mac(expected_mac.size(), 0x00);
    unsigned int mac_size = 0;

    ASSERT_NE(
        hmac.call(
            HMAC_Init, key.data(), static_cast<int>(key.size()), v.md_func()),
        0);

    ASSERT_NE(hmac.call(HMAC_Update, data.data(), data.size()), 0);

    ASSERT_NE(hmac.call(HMAC_Final, mac.data(), &mac_size), 0);
    ASSERT_EQ(mac_size, expected_mac.size());

    ASSERT_EQ(hex::fromBytes(mac), v.mac_hex);
  }
}

TEST(HmacCtxTest, TestVectorErgonomic) {
  for (const TestVector& v : testVectors()) {
    std::vector<uint8_t> key = v.key();
    std::vector<uint8_t> data = v.data();
    std::vector<uint8_t> expected_mac = v.mac();

    std::vector<uint8_t> mac(expected_mac.size(), 0x00);
    uint32_t mac_size = 0;

    auto hmac = HmacCtx();
    ASSERT_TRUE(hmac.init(v.md_func(), key));
    ASSERT_TRUE(hmac.update(data));
    ASSERT_TRUE(hmac.final(mac, &mac_size));
    ASSERT_EQ(mac_size, expected_mac.size());

    ASSERT_EQ(hex::fromBytes(mac), v.mac_hex);
  }
}

TEST(HmacCtxTest, TestVectorErgonomicInitEx) {
  for (const TestVector& v : testVectors()) {
    std::vector<uint8_t> key = v.key();
    std::vector<uint8_t> data = v.data();
    std::vector<uint8_t> expected_mac = v.mac();

    std::vector<uint8_t> mac(expected_mac.size(), 0x00);
    uint32_t mac_size = 0;

    auto hmac = HmacCtx();
    ASSERT_TRUE(hmac.initEx(v.md_func(), key, nullptr));
    ASSERT_TRUE(hmac.update(data));
    ASSERT_TRUE(hmac.final(mac, &mac_size));
    ASSERT_EQ(mac_size, expected_mac.size());

    ASSERT_EQ(hex::fromBytes(mac), v.mac_hex);
  }
}

TEST(HmacCtxTest, Size) {
  auto hmac = HmacCtx();
  ASSERT_TRUE(hmac.init(EVP_sha256(), std::vector<uint8_t>(20, 0x0b)));
  ASSERT_EQ(hmac.size(), 32);

  auto hmac512 = HmacCtx();
  ASSERT_TRUE(hmac512.init(EVP_sha512(), std::vector<uint8_t>(20, 0x0b)));
  ASSERT_EQ(hmac512.size(), 64);

  auto hmac1 = HmacCtx();
  ASSERT_TRUE(hmac1.init(EVP_sha1(), std::vector<uint8_t>(20, 0x0b)));
  ASSERT_EQ(hmac1.size(), 20);
}

TEST(HmacCtxTest, GetMd) {
  auto hmac = HmacCtx();
  ASSERT_TRUE(hmac.init(EVP_sha256(), std::vector<uint8_t>(20, 0x0b)));
  ASSERT_EQ(hmac.getMd(), EVP_sha256());

  auto hmac512 = HmacCtx();
  ASSERT_TRUE(hmac512.init(EVP_sha512(), std::vector<uint8_t>(20, 0x0b)));
  ASSERT_EQ(hmac512.getMd(), EVP_sha512());
}

TEST(HmacCtxTest, Reset) {
  const TestVector& v = testVectors()[0];
  std::vector<uint8_t> key = v.key();
  std::vector<uint8_t> data = v.data();
  std::vector<uint8_t> expected_mac = v.mac();

  auto hmac = HmacCtx();
  ASSERT_TRUE(hmac.init(v.md_func(), key));

  // First HMAC computation
  {
    std::vector<uint8_t> mac(expected_mac.size(), 0x00);
    uint32_t mac_size = 0;
    ASSERT_TRUE(hmac.update(data));
    ASSERT_TRUE(hmac.final(mac, &mac_size));
    ASSERT_EQ(hex::fromBytes(mac), v.mac_hex);
  }

  // Reset and compute again
  ASSERT_TRUE(hmac.reset());
  ASSERT_TRUE(hmac.init(v.md_func(), key));

  {
    std::vector<uint8_t> mac(expected_mac.size(), 0x00);
    uint32_t mac_size = 0;
    ASSERT_TRUE(hmac.update(data));
    ASSERT_TRUE(hmac.final(mac, &mac_size));
    ASSERT_EQ(hex::fromBytes(mac), v.mac_hex);
  }
}

TEST(HmacCtxTest, Copy) {
  const TestVector& v = testVectors()[0];
  std::vector<uint8_t> key = v.key();
  std::vector<uint8_t> data = v.data();
  std::vector<uint8_t> expected_mac = v.mac();

  auto hmac = HmacCtx();
  ASSERT_TRUE(hmac.init(v.md_func(), key));
  ASSERT_TRUE(hmac.update(data));

  auto hmac_copy = hmac.copy();
  ASSERT_NE(hmac_copy.get(), nullptr);

  // Finalize original
  {
    std::vector<uint8_t> mac(expected_mac.size(), 0x00);
    uint32_t mac_size = 0;
    ASSERT_TRUE(hmac.final(mac, &mac_size));
    ASSERT_EQ(hex::fromBytes(mac), v.mac_hex);
  }

  // Finalize copy
  {
    std::vector<uint8_t> mac(expected_mac.size(), 0x00);
    uint32_t mac_size = 0;
    ASSERT_TRUE(hmac_copy.final(mac, &mac_size));
    ASSERT_EQ(hex::fromBytes(mac), v.mac_hex);
  }
}

TEST(HmacCtxTest, ConvertionFrom) {
  HmacCtx hmac;
  ASSERT_NE(hmac.get(), nullptr);

  std::unique_ptr<HMAC_CTX, decltype([](HMAC_CTX* ptr) { HMAC_CTX_free(ptr); })>
      hmac_ctx = std::move(hmac);

  const TestVector& v = testVectors()[0];
  std::vector<uint8_t> key = v.key();
  std::vector<uint8_t> data = v.data();
  std::vector<uint8_t> expected_mac = v.mac();

  std::vector<uint8_t> mac(expected_mac.size(), 0x00);
  unsigned int mac_size = 0;

  ASSERT_NE(
      HMAC_Init(
          hmac_ctx.get(),
          key.data(),
          static_cast<int>(key.size()),
          v.md_func()),
      0);

  ASSERT_NE(HMAC_Update(hmac_ctx.get(), data.data(), data.size()), 0);

  ASSERT_NE(HMAC_Final(hmac_ctx.get(), mac.data(), &mac_size), 0);
  ASSERT_EQ(mac_size, expected_mac.size());

  ASSERT_EQ(hex::fromBytes(mac), v.mac_hex);
}

TEST(HmacCtxTest, ConvertionTo) {
  std::unique_ptr<HMAC_CTX, decltype([](HMAC_CTX* ptr) { HMAC_CTX_free(ptr); })>
      hmac_ctx(HMAC_CTX_new());
  HmacCtx hmac(std::move(hmac_ctx));
  ASSERT_NE(hmac.get(), nullptr);

  const TestVector& v = testVectors()[0];
  std::vector<uint8_t> key = v.key();
  std::vector<uint8_t> data = v.data();
  std::vector<uint8_t> expected_mac = v.mac();

  std::vector<uint8_t> mac(expected_mac.size(), 0x00);
  uint32_t mac_size = 0;

  ASSERT_TRUE(hmac.init(v.md_func(), key));
  ASSERT_TRUE(hmac.update(data));
  ASSERT_TRUE(hmac.final(mac, &mac_size));
  ASSERT_EQ(mac_size, expected_mac.size());

  ASSERT_EQ(hex::fromBytes(mac), v.mac_hex);
}

TEST(HmacCtxTest, MultipleUpdates) {
  const TestVector& v = testVectors()[0];
  std::vector<uint8_t> key = v.key();
  std::vector<uint8_t> data = v.data();
  std::vector<uint8_t> expected_mac = v.mac();

  auto hmac = HmacCtx();
  ASSERT_TRUE(hmac.init(v.md_func(), key));

  // Split data into multiple updates
  size_t split = data.size() / 2;
  ASSERT_TRUE(hmac.update(data.data(), split));
  ASSERT_TRUE(hmac.update(data.data() + split, data.size() - split));

  std::vector<uint8_t> mac(expected_mac.size(), 0x00);
  uint32_t mac_size = 0;
  ASSERT_TRUE(hmac.final(mac, &mac_size));
  ASSERT_EQ(mac_size, expected_mac.size());

  ASSERT_EQ(hex::fromBytes(mac), v.mac_hex);
}

} // namespace meta_crypto::osslpp
