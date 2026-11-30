// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include <gtest/gtest.h>
#include <openssl/bn.h>
#include <cstring>
#include <memory>

#include "meta_crypto/osslpp/Bignum.h"
#include "meta_crypto/osslpp/smartpointers/Bignum.h"

namespace meta_crypto::osslpp {
namespace {

TEST(BignumTest, MakeUnique) {
  auto bn = Bignum();
  ASSERT_NE(bn.get(), nullptr);
}

TEST(BignumTest, SetGetWord) {
  auto bn = Bignum();
  ASSERT_TRUE(bn.setWord(12345));
  ASSERT_EQ(bn.getWord(), 12345ul);
}

TEST(BignumTest, IsZero) {
  auto bn = Bignum();
  ASSERT_TRUE(bn.setWord(0));
  ASSERT_TRUE(bn.isZero());
  ASSERT_TRUE(bn.setWord(1));
  ASSERT_FALSE(bn.isZero());
}

TEST(BignumTest, IsOne) {
  auto bn = Bignum();
  ASSERT_TRUE(bn.setWord(1));
  ASSERT_TRUE(bn.isOne());
  ASSERT_TRUE(bn.setWord(2));
  ASSERT_FALSE(bn.isOne());
}

TEST(BignumTest, IsOdd) {
  auto bn = Bignum();
  ASSERT_TRUE(bn.setWord(3));
  ASSERT_TRUE(bn.isOdd());
  ASSERT_TRUE(bn.setWord(4));
  ASSERT_FALSE(bn.isOdd());
}

TEST(BignumTest, NumBits) {
  auto bn = Bignum();
  ASSERT_TRUE(bn.setWord(255));
  ASSERT_EQ(bn.numBits(), 8);
  ASSERT_TRUE(bn.setWord(256));
  ASSERT_EQ(bn.numBits(), 9);
}

TEST(BignumTest, NumBytes) {
  auto bn = Bignum();
  ASSERT_TRUE(bn.setWord(255));
  ASSERT_EQ(bn.numBytes(), 1);
  ASSERT_TRUE(bn.setWord(256));
  ASSERT_EQ(bn.numBytes(), 2);
}

TEST(BignumTest, SetClearBit) {
  auto bn = Bignum();
  ASSERT_TRUE(bn.setWord(0));
  ASSERT_TRUE(bn.setBit(5));
  ASSERT_TRUE(bn.isBitSet(5));
  ASSERT_EQ(bn.getWord(), 32ul);
  ASSERT_TRUE(bn.clearBit(5));
  ASSERT_FALSE(bn.isBitSet(5));
  ASSERT_EQ(bn.getWord(), 0ul);
}

TEST(BignumTest, Cmp) {
  auto a = Bignum();
  auto b = Bignum();
  ASSERT_TRUE(a.setWord(10));
  ASSERT_TRUE(b.setWord(20));
  ASSERT_LT(a.cmp(b), 0);
  ASSERT_GT(b.cmp(a), 0);
  ASSERT_TRUE(b.setWord(10));
  ASSERT_EQ(a.cmp(b), 0);
}

TEST(BignumTest, Add) {
  auto a = Bignum();
  auto b = Bignum();
  auto result = Bignum();
  ASSERT_TRUE(a.setWord(10));
  ASSERT_TRUE(b.setWord(20));
  ASSERT_TRUE(result.add(a, b));
  ASSERT_EQ(result.getWord(), 30ul);
}

TEST(BignumTest, Sub) {
  auto a = Bignum();
  auto b = Bignum();
  auto result = Bignum();
  ASSERT_TRUE(a.setWord(30));
  ASSERT_TRUE(b.setWord(20));
  ASSERT_TRUE(result.sub(a, b));
  ASSERT_EQ(result.getWord(), 10ul);
}

TEST(BignumTest, Mul) {
  auto a = Bignum();
  auto b = Bignum();
  auto result = Bignum();
  BN_CTX* ctx = BN_CTX_new();
  ASSERT_NE(ctx, nullptr);
  ASSERT_TRUE(a.setWord(5));
  ASSERT_TRUE(b.setWord(6));
  ASSERT_TRUE(result.mul(a, b, ctx));
  ASSERT_EQ(result.getWord(), 30ul);
  BN_CTX_free(ctx);
}

TEST(BignumTest, Div) {
  auto num = Bignum();
  auto divisor = Bignum();
  auto quotient = Bignum();
  auto remainder = Bignum();
  BN_CTX* ctx = BN_CTX_new();
  ASSERT_NE(ctx, nullptr);
  ASSERT_TRUE(num.setWord(17));
  ASSERT_TRUE(divisor.setWord(5));
  ASSERT_TRUE(quotient.div(&remainder, num, divisor, ctx));
  ASSERT_EQ(quotient.getWord(), 3ul);
  ASSERT_EQ(remainder.getWord(), 2ul);
  BN_CTX_free(ctx);
}

TEST(BignumTest, ModExp) {
  auto base = Bignum();
  auto exp = Bignum();
  auto mod = Bignum();
  auto result = Bignum();
  BN_CTX* ctx = BN_CTX_new();
  ASSERT_NE(ctx, nullptr);
  ASSERT_TRUE(base.setWord(2));
  ASSERT_TRUE(exp.setWord(10));
  ASSERT_TRUE(mod.setWord(1000));
  ASSERT_TRUE(result.modExp(base, exp, mod, ctx));
  ASSERT_EQ(result.getWord(), 24ul); // 2^10 = 1024, 1024 mod 1000 = 24
  BN_CTX_free(ctx);
}

TEST(BignumTest, WordArithmetic) {
  auto bn = Bignum();
  ASSERT_TRUE(bn.setWord(100));
  ASSERT_TRUE(bn.addWord(50));
  ASSERT_EQ(bn.getWord(), 150ul);
  ASSERT_TRUE(bn.subWord(30));
  ASSERT_EQ(bn.getWord(), 120ul);
  ASSERT_TRUE(bn.mulWord(2));
  ASSERT_EQ(bn.getWord(), 240ul);
  unsigned long remainder = bn.divWord(7);
  ASSERT_EQ(bn.getWord(), 34ul);
  ASSERT_EQ(remainder, 2ul);
}

TEST(BignumTest, Shift) {
  auto a = Bignum();
  auto result = Bignum();
  ASSERT_TRUE(a.setWord(1));
  ASSERT_TRUE(result.lshift(a, 8));
  ASSERT_EQ(result.getWord(), 256ul);
  ASSERT_TRUE(result.rshift(result, 4));
  ASSERT_EQ(result.getWord(), 16ul);
}

TEST(BignumTest, Bin2Bn) {
  auto bn = Bignum();
  uint8_t data[] = {0x01, 0x02, 0x03, 0x04};
  ASSERT_TRUE(bn.bin2bn(data, sizeof(data)));
  ASSERT_EQ(bn.getWord(), 0x01020304ul);
}

TEST(BignumTest, Bn2Bin) {
  auto bn = Bignum();
  ASSERT_TRUE(bn.setWord(0x01020304));
  uint8_t data[4];
  int len = bn.bn2bin(data);
  ASSERT_EQ(len, 4);
  ASSERT_EQ(data[0], 0x01);
  ASSERT_EQ(data[1], 0x02);
  ASSERT_EQ(data[2], 0x03);
  ASSERT_EQ(data[3], 0x04);
}

TEST(BignumTest, Hex2Bn) {
  auto bn = Bignum();
  ASSERT_TRUE(bn.hex2bn("DEADBEEF"));
  ASSERT_EQ(bn.getWord(), 0xDEADBEEFul);
}

TEST(BignumTest, Bn2Hex) {
  auto bn = Bignum();
  ASSERT_TRUE(bn.setWord(0xCAFE));
  char* hex = bn.bn2hex();
  ASSERT_NE(hex, nullptr);
  ASSERT_STREQ(hex, "CAFE");
  OPENSSL_free(hex);
}

TEST(BignumTest, Dec2Bn) {
  auto bn = Bignum();
  ASSERT_TRUE(bn.dec2bn("12345"));
  ASSERT_EQ(bn.getWord(), 12345ul);
}

TEST(BignumTest, Bn2Dec) {
  auto bn = Bignum();
  ASSERT_TRUE(bn.setWord(12345));
  char* dec = bn.bn2dec();
  ASSERT_NE(dec, nullptr);
  ASSERT_STREQ(dec, "12345");
  OPENSSL_free(dec);
}

TEST(BignumTest, Copy) {
  auto a = Bignum();
  auto b = Bignum();
  ASSERT_TRUE(a.setWord(42));
  ASSERT_TRUE(b.copy(a));
  ASSERT_EQ(b.getWord(), 42ul);
}

TEST(BignumTest, Dup) {
  auto a = Bignum();
  ASSERT_TRUE(a.setWord(42));
  auto b = a.dup();
  ASSERT_NE(b.get(), nullptr);
  ASSERT_EQ(b.getWord(), 42ul);
  ASSERT_NE(a.get(), b.get());
}

TEST(BignumTest, Swap) {
  auto a = Bignum();
  auto b = Bignum();
  ASSERT_TRUE(a.setWord(10));
  ASSERT_TRUE(b.setWord(20));
  a.swap(b);
  ASSERT_EQ(a.getWord(), 20ul);
  ASSERT_EQ(b.getWord(), 10ul);
}

TEST(BignumTest, Clear) {
  auto bn = Bignum();
  ASSERT_TRUE(bn.setWord(12345));
  bn.clear();
  ASSERT_TRUE(bn.isZero());
}

TEST(BignumTest, Rand) {
  auto bn = Bignum();
  ASSERT_TRUE(bn.rand(128, BN_RAND_TOP_ONE, BN_RAND_BOTTOM_ODD));
  ASSERT_EQ(bn.numBits(), 128);
  ASSERT_TRUE(bn.isOdd());
}

TEST(BignumTest, Call) {
  auto bn = Bignum();
  ASSERT_TRUE(bn.setWord(100));
  int bits = bn.call(BN_num_bits);
  ASSERT_EQ(bits, 7);
}

TEST(BignumTest, Wrap) {
  BIGNUM* raw = BN_new();
  ASSERT_NE(raw, nullptr);
  BN_set_word(raw, 999);

  auto bn = Bignum(raw);
  ASSERT_EQ(bn.get(), raw);
  ASSERT_EQ(bn.getWord(), 999ul);
}

TEST(BignumTest, Release) {
  auto bn = Bignum();
  ASSERT_TRUE(bn.setWord(777));
  BIGNUM* raw = bn.release();
  ASSERT_NE(raw, nullptr);
  ASSERT_EQ(BN_get_word(raw), 777ul);
  ASSERT_EQ(bn.get(), nullptr);
  BN_free(raw);
}

TEST(BignumTest, NullptrConstruct) {
  Bignum bn(nullptr);
  ASSERT_EQ(bn.get(), nullptr);
  ASSERT_FALSE(bn);
  ASSERT_TRUE(bn == nullptr);
  ASSERT_FALSE(bn != nullptr);
}

TEST(BignumTest, BoolOperator) {
  auto bn = Bignum();
  ASSERT_TRUE(bn);
  ASSERT_TRUE(bn != nullptr);
  ASSERT_FALSE(bn == nullptr);
}

TEST(BignumTest, ConvertFrom) {
  auto bn = Bignum();
  ASSERT_TRUE(bn.setWord(123));

  std::unique_ptr<BIGNUM, decltype([](BIGNUM* ptr) { BN_free(ptr); })> raw_bn =
      std::move(bn);

  ASSERT_NE(raw_bn.get(), nullptr);
  ASSERT_EQ(BN_get_word(raw_bn.get()), 123ul);
}

TEST(BignumTest, ConvertTo) {
  std::unique_ptr<BIGNUM, decltype([](BIGNUM* ptr) { BN_free(ptr); })> raw_bn(
      BN_new());
  BN_set_word(raw_bn.get(), 456);

  Bignum bn(std::move(raw_bn));
  ASSERT_NE(bn.get(), nullptr);
  ASSERT_EQ(bn.getWord(), 456ul);
}

TEST(BignumTest, Sqr) {
  auto a = Bignum();
  auto result = Bignum();
  BN_CTX* ctx = BN_CTX_new();
  ASSERT_NE(ctx, nullptr);
  ASSERT_TRUE(a.setWord(7));
  ASSERT_TRUE(result.sqr(a, ctx));
  ASSERT_EQ(result.getWord(), 49ul);
  BN_CTX_free(ctx);
}

TEST(BignumTest, ModMul) {
  auto a = Bignum();
  auto b = Bignum();
  auto m = Bignum();
  auto result = Bignum();
  BN_CTX* ctx = BN_CTX_new();
  ASSERT_NE(ctx, nullptr);
  ASSERT_TRUE(a.setWord(7));
  ASSERT_TRUE(b.setWord(8));
  ASSERT_TRUE(m.setWord(10));
  ASSERT_TRUE(result.modMul(a, b, m, ctx));
  ASSERT_EQ(result.getWord(), 6ul); // 7*8=56, 56 mod 10 = 6
  BN_CTX_free(ctx);
}

TEST(BignumTest, Gcd) {
  auto a = Bignum();
  auto b = Bignum();
  auto result = Bignum();
  BN_CTX* ctx = BN_CTX_new();
  ASSERT_NE(ctx, nullptr);
  ASSERT_TRUE(a.setWord(48));
  ASSERT_TRUE(b.setWord(18));
  ASSERT_TRUE(result.gcd(a, b, ctx));
  ASSERT_EQ(result.getWord(), 6ul);
  BN_CTX_free(ctx);
}

} // namespace
} // namespace meta_crypto::osslpp
