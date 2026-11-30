// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include <gtest/gtest.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include <openssl/ossl_typ.h>
#include <memory>

#include "meta_crypto/osslpp/EcGroup.h"
#include "meta_crypto/osslpp/smartpointers/EcGroup.h"

namespace meta_crypto::osslpp {
namespace {

TEST(EcGroupTest, MakeUnique) {
  auto group = EcGroup();
  ASSERT_EQ(group.get(), nullptr);
}

TEST(EcGroupTest, NewByCurveName) {
  auto group = EcGroup();
  ASSERT_TRUE(group.newByCurveName(NID_X9_62_prime256v1));
  ASSERT_NE(group.get(), nullptr);
}

TEST(EcGroupTest, GetCurveName) {
  auto group = EcGroup();
  ASSERT_TRUE(group.newByCurveName(NID_secp384r1));
  ASSERT_EQ(group.getCurveName(), NID_secp384r1);
}

TEST(EcGroupTest, GetDegree) {
  auto group = EcGroup();
  ASSERT_TRUE(group.newByCurveName(NID_X9_62_prime256v1));
  ASSERT_EQ(group.getDegree(), 256);
}

TEST(EcGroupTest, GetOrderBits) {
  auto group = EcGroup();
  ASSERT_TRUE(group.newByCurveName(NID_X9_62_prime256v1));
  ASSERT_EQ(group.orderBits(), 256);
}

TEST(EcGroupTest, Get0Generator) {
  auto group = EcGroup();
  ASSERT_TRUE(group.newByCurveName(NID_X9_62_prime256v1));
  const EC_POINT* generator = group.get0Generator();
  ASSERT_NE(generator, nullptr);
}

TEST(EcGroupTest, Get0Order) {
  auto group = EcGroup();
  ASSERT_TRUE(group.newByCurveName(NID_X9_62_prime256v1));
  const BIGNUM* order = group.get0Order();
  ASSERT_NE(order, nullptr);
}

TEST(EcGroupTest, Get0Cofactor) {
  auto group = EcGroup();
  ASSERT_TRUE(group.newByCurveName(NID_X9_62_prime256v1));
  const BIGNUM* cofactor = group.get0Cofactor();
  ASSERT_NE(cofactor, nullptr);
}

TEST(EcGroupTest, SetGetAsn1Flag) {
  auto group = EcGroup();
  ASSERT_TRUE(group.newByCurveName(NID_X9_62_prime256v1));
  group.setAsn1Flag(OPENSSL_EC_NAMED_CURVE);
  ASSERT_EQ(group.getAsn1Flag(), OPENSSL_EC_NAMED_CURVE);
}

TEST(EcGroupTest, SetGetPointConversionForm) {
  auto group = EcGroup();
  ASSERT_TRUE(group.newByCurveName(NID_X9_62_prime256v1));
  group.setPointConversionForm(POINT_CONVERSION_COMPRESSED);
  ASSERT_EQ(group.getPointConversionForm(), POINT_CONVERSION_COMPRESSED);
}

TEST(EcGroupTest, Check) {
  auto group = EcGroup();
  ASSERT_TRUE(group.newByCurveName(NID_X9_62_prime256v1));
  ASSERT_TRUE(group.check(nullptr));
}

TEST(EcGroupTest, CheckDiscriminant) {
  auto group = EcGroup();
  ASSERT_TRUE(group.newByCurveName(NID_X9_62_prime256v1));
  ASSERT_TRUE(group.checkDiscriminant(nullptr));
}

TEST(EcGroupTest, Dup) {
  auto group1 = EcGroup();
  ASSERT_TRUE(group1.newByCurveName(NID_secp384r1));

  auto group2 = group1.dup();
  ASSERT_NE(group2.get(), nullptr);
  ASSERT_EQ(group2.getCurveName(), NID_secp384r1);
}

TEST(EcGroupTest, Cmp) {
  auto group1 = EcGroup();
  ASSERT_TRUE(group1.newByCurveName(NID_X9_62_prime256v1));

  auto group2 = EcGroup();
  ASSERT_TRUE(group2.newByCurveName(NID_X9_62_prime256v1));

  ASSERT_EQ(group1.cmp(group2, nullptr), 0);
}

TEST(EcGroupTest, CmpDifferent) {
  auto group1 = EcGroup();
  ASSERT_TRUE(group1.newByCurveName(NID_X9_62_prime256v1));

  auto group2 = EcGroup();
  ASSERT_TRUE(group2.newByCurveName(NID_secp384r1));

  ASSERT_NE(group1.cmp(group2, nullptr), 0);
}

TEST(EcGroupTest, MethodOf) {
  auto group = EcGroup();
  ASSERT_TRUE(group.newByCurveName(NID_X9_62_prime256v1));
  const EC_METHOD* method = group.methodOf();
  ASSERT_NE(method, nullptr);
}

TEST(EcGroupTest, HavePrecomputeMult) {
  auto group = EcGroup();
  ASSERT_TRUE(group.newByCurveName(NID_X9_62_prime256v1));
  // Initially, group may or may not have precomputation
  (void)group.havePrecomputeMult();
  ASSERT_TRUE(group.precomputeMult(nullptr));
  ASSERT_TRUE(group.havePrecomputeMult());
}

TEST(EcGroupTest, Call) {
  auto group = EcGroup();
  ASSERT_TRUE(group.newByCurveName(NID_X9_62_prime256v1));
  int degree = group.call(EC_GROUP_get_degree);
  ASSERT_EQ(degree, 256);
}

TEST(EcGroupTest, Wrap) {
  EC_GROUP* raw_group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
  ASSERT_NE(raw_group, nullptr);

  auto group = EcGroup(raw_group);
  ASSERT_EQ(group.get(), raw_group);
  ASSERT_EQ(group.getCurveName(), NID_X9_62_prime256v1);
}

TEST(EcGroupTest, ConvertFrom) {
  auto group = EcGroup();
  ASSERT_TRUE(group.newByCurveName(NID_X9_62_prime256v1));

  std::unique_ptr<EC_GROUP, decltype([](EC_GROUP* ptr) { EC_GROUP_free(ptr); })>
      raw_group = std::move(group);

  ASSERT_NE(raw_group.get(), nullptr);
  ASSERT_EQ(EC_GROUP_get_curve_name(raw_group.get()), NID_X9_62_prime256v1);
}

TEST(EcGroupTest, ConvertTo) {
  std::unique_ptr<EC_GROUP, decltype([](EC_GROUP* ptr) { EC_GROUP_free(ptr); })>
      raw_group(EC_GROUP_new_by_curve_name(NID_secp384r1));

  EcGroup group(std::move(raw_group));
  ASSERT_NE(group.get(), nullptr);
  ASSERT_EQ(group.getCurveName(), NID_secp384r1);
}

TEST(EcGroupTest, SetCurveName) {
  auto group = EcGroup();
  ASSERT_TRUE(group.newByCurveName(NID_X9_62_prime256v1));

  group.setCurveName(NID_secp256k1);
  ASSERT_EQ(group.getCurveName(), NID_secp256k1);
}

TEST(EcGroupTest, GetOrder) {
  auto group = EcGroup();
  ASSERT_TRUE(group.newByCurveName(NID_X9_62_prime256v1));

  BIGNUM* order = BN_new();
  ASSERT_NE(order, nullptr);
  ASSERT_TRUE(group.getOrder(order, nullptr));
  ASSERT_GT(BN_num_bits(order), 0);
  BN_free(order);
}

TEST(EcGroupTest, GetCofactor) {
  auto group = EcGroup();
  ASSERT_TRUE(group.newByCurveName(NID_X9_62_prime256v1));

  BIGNUM* cofactor = BN_new();
  ASSERT_NE(cofactor, nullptr);
  ASSERT_TRUE(group.getCofactor(cofactor, nullptr));
  ASSERT_TRUE(BN_is_one(cofactor));
  BN_free(cofactor);
}

TEST(EcGroupTest, GetCurve) {
  auto group = EcGroup();
  ASSERT_TRUE(group.newByCurveName(NID_X9_62_prime256v1));

  BIGNUM* p = BN_new();
  BIGNUM* a = BN_new();
  BIGNUM* b = BN_new();
  ASSERT_NE(p, nullptr);
  ASSERT_NE(a, nullptr);
  ASSERT_NE(b, nullptr);

  ASSERT_TRUE(group.getCurve(p, a, b, nullptr));
  ASSERT_GT(BN_num_bits(p), 0);
  ASSERT_GT(BN_num_bits(a), 0);
  ASSERT_GT(BN_num_bits(b), 0);

  BN_free(p);
  BN_free(a);
  BN_free(b);
}

TEST(EcGroupTest, NewCurveGFp) {
  auto group = EcGroup();

  BIGNUM* p = BN_new();
  BIGNUM* a = BN_new();
  BIGNUM* b = BN_new();

  // Use small prime for testing
  BN_set_word(p, 23);
  BN_set_word(a, 1);
  BN_set_word(b, 1);

  ASSERT_TRUE(group.newCurveGFp(p, a, b, nullptr));
  ASSERT_NE(group.get(), nullptr);

  BN_free(p);
  BN_free(a);
  BN_free(b);
}

} // namespace
} // namespace meta_crypto::osslpp
