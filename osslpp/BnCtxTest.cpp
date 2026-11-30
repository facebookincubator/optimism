// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include <gtest/gtest.h>
#include <openssl/bn.h>
#include <memory>

#include "meta_crypto/osslpp/BnCtx.h"
#include "meta_crypto/osslpp/smartpointers/BnCtx.h"

namespace meta_crypto::osslpp {
namespace {

TEST(BnCtxTest, MakeUnique) {
  auto ctx = BnCtx();
  ASSERT_NE(ctx.get(), nullptr);
}

TEST(BnCtxTest, SecureNew) {
  auto ctx = BnCtx::secureNew();
  ASSERT_NE(ctx.get(), nullptr);
}

TEST(BnCtxTest, StartEnd) {
  auto ctx = BnCtx();
  ctx.start();
  BIGNUM* bn = ctx.getBignum();
  ASSERT_NE(bn, nullptr);
  BN_set_word(bn, 42);
  ASSERT_EQ(BN_get_word(bn), 42ul);
  ctx.end();
}

TEST(BnCtxTest, GetMultipleBignums) {
  auto ctx = BnCtx();
  ctx.start();
  BIGNUM* bn1 = ctx.getBignum();
  BIGNUM* bn2 = ctx.getBignum();
  BIGNUM* bn3 = ctx.getBignum();
  ASSERT_NE(bn1, nullptr);
  ASSERT_NE(bn2, nullptr);
  ASSERT_NE(bn3, nullptr);
  ASSERT_NE(bn1, bn2);
  ASSERT_NE(bn2, bn3);
  BN_set_word(bn1, 1);
  BN_set_word(bn2, 2);
  BN_set_word(bn3, 3);
  ASSERT_EQ(BN_get_word(bn1), 1ul);
  ASSERT_EQ(BN_get_word(bn2), 2ul);
  ASSERT_EQ(BN_get_word(bn3), 3ul);
  ctx.end();
}

TEST(BnCtxTest, NestedStartEnd) {
  auto ctx = BnCtx();
  ctx.start();
  BIGNUM* bn1 = ctx.getBignum();
  BN_set_word(bn1, 10);

  ctx.start();
  BIGNUM* bn2 = ctx.getBignum();
  BN_set_word(bn2, 20);
  ctx.end();

  // bn1 should still be valid
  ASSERT_EQ(BN_get_word(bn1), 10ul);
  ctx.end();
}

TEST(BnCtxTest, Frame) {
  auto ctx = BnCtx();
  {
    auto frame = ctx.frame();
    BIGNUM* bn = frame.getBignum();
    ASSERT_NE(bn, nullptr);
    BN_set_word(bn, 100);
    ASSERT_EQ(BN_get_word(bn), 100ul);
  }
  // Frame automatically calls end() when destroyed
}

TEST(BnCtxTest, NestedFrames) {
  auto ctx = BnCtx();
  {
    auto frame1 = ctx.frame();
    BIGNUM* bn1 = frame1.getBignum();
    BN_set_word(bn1, 1);
    {
      auto frame2 = ctx.frame();
      BIGNUM* bn2 = frame2.getBignum();
      BN_set_word(bn2, 2);
      ASSERT_EQ(BN_get_word(bn2), 2ul);
    }
    ASSERT_EQ(BN_get_word(bn1), 1ul);
  }
}

TEST(BnCtxTest, UseWithBnOperations) {
  auto ctx = BnCtx();
  ctx.start();

  BIGNUM* a = ctx.getBignum();
  BIGNUM* b = ctx.getBignum();
  BIGNUM* result = ctx.getBignum();

  BN_set_word(a, 12);
  BN_set_word(b, 5);
  BN_mul(result, a, b, ctx.get());

  ASSERT_EQ(BN_get_word(result), 60ul);
  ctx.end();
}

TEST(BnCtxTest, Call) {
  auto ctx = BnCtx();
  ctx.call(BN_CTX_start);
  BIGNUM* bn = ctx.call(BN_CTX_get);
  ASSERT_NE(bn, nullptr);
  ctx.call(BN_CTX_end);
}

TEST(BnCtxTest, Wrap) {
  BN_CTX* raw = BN_CTX_new();
  ASSERT_NE(raw, nullptr);

  auto ctx = BnCtx(raw);
  ASSERT_EQ(ctx.get(), raw);
}

TEST(BnCtxTest, Release) {
  auto ctx = BnCtx();
  BN_CTX* raw = ctx.release();
  ASSERT_NE(raw, nullptr);
  ASSERT_EQ(ctx.get(), nullptr);
  BN_CTX_free(raw);
}

TEST(BnCtxTest, NullptrConstruct) {
  BnCtx ctx(nullptr);
  ASSERT_EQ(ctx.get(), nullptr);
  ASSERT_FALSE(ctx);
  ASSERT_TRUE(ctx == nullptr);
  ASSERT_FALSE(ctx != nullptr);
}

TEST(BnCtxTest, BoolOperator) {
  auto ctx = BnCtx();
  ASSERT_TRUE(ctx);
  ASSERT_TRUE(ctx != nullptr);
  ASSERT_FALSE(ctx == nullptr);
}

TEST(BnCtxTest, ConvertFrom) {
  auto ctx = BnCtx();

  std::unique_ptr<BN_CTX, decltype([](BN_CTX* ptr) { BN_CTX_free(ptr); })>
      raw_ctx = std::move(ctx);

  ASSERT_NE(raw_ctx.get(), nullptr);
}

TEST(BnCtxTest, ConvertTo) {
  std::unique_ptr<BN_CTX, decltype([](BN_CTX* ptr) { BN_CTX_free(ptr); })>
      raw_ctx(BN_CTX_new());

  BnCtx ctx(std::move(raw_ctx));
  ASSERT_NE(ctx.get(), nullptr);
}

} // namespace
} // namespace meta_crypto::osslpp
