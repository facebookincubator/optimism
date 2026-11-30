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
#include <stddef.h>
#include <stdint.h>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "meta_crypto/osslpp/EcPoint.h"
#include "meta_crypto/osslpp/smartpointers/EcPoint.h"
#include "meta_crypto/util/Hex.h"

namespace meta_crypto::osslpp {
namespace {

struct TestVector {
  const std::string_view x_hex;
  const std::string_view y_hex;
  const std::string_view uncompressed_hex;
  const std::string_view compressed_hex;

  std::vector<uint8_t> x() const {
    return hex::toBytes(x_hex);
  }

  std::vector<uint8_t> y() const {
    return hex::toBytes(y_hex);
  }

  std::vector<uint8_t> uncompressed() const {
    return hex::toBytes(uncompressed_hex);
  }

  std::vector<uint8_t> compressed() const {
    return hex::toBytes(compressed_hex);
  }
};

std::span<const TestVector> testVectors() {
  static const std::vector<TestVector>* kTestVectors = new std::vector<
      TestVector>(
      {// Test Vector #1: P-256 Generator point
       TestVector{
           .x_hex =
               "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
           .y_hex =
               "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
           .uncompressed_hex =
               "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
           .compressed_hex =
               "036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
       },
       // Test Vector #2: Another P-256 point
       TestVector{
           .x_hex =
               "7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978",
           .y_hex =
               "07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1",
           .uncompressed_hex =
               "047cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc4766997807775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1",
           .compressed_hex =
               "037cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978",
       }});
  return *kTestVectors;
}

} // namespace

TEST(EcPointTest, MakeUnique) {
  EC_GROUP* group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
  ASSERT_NE(group, nullptr);

  auto point = EcPoint(group);
  ASSERT_NE(point.get(), nullptr);

  EC_GROUP_free(group);
}

TEST(EcPointTest, FromSmartPtr) {
  EC_GROUP* group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
  ASSERT_NE(group, nullptr);

  UniquePtr<EC_POINT> pt(EC_POINT_new(group));
  ASSERT_NE(pt.get(), nullptr);

  auto point = EcPoint(std::move(pt));
  ASSERT_NE(point.get(), nullptr);

  EC_GROUP_free(group);
}

TEST(EcPointTest, SetGetAffineCoordinates) {
  EC_GROUP* group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
  ASSERT_NE(group, nullptr);

  for (const TestVector& v : testVectors()) {
    auto x_bytes = v.x();
    auto y_bytes = v.y();

    BIGNUM* x =
        BN_bin2bn(x_bytes.data(), static_cast<int>(x_bytes.size()), nullptr);
    BIGNUM* y =
        BN_bin2bn(y_bytes.data(), static_cast<int>(y_bytes.size()), nullptr);
    ASSERT_NE(x, nullptr);
    ASSERT_NE(y, nullptr);

    auto point = EcPoint(group);
    ASSERT_TRUE(point.setAffineCoordinates(group, x, y, nullptr));

    BIGNUM* x_out = BN_new();
    BIGNUM* y_out = BN_new();
    ASSERT_TRUE(point.getAffineCoordinates(group, x_out, y_out, nullptr));

    ASSERT_EQ(0, BN_cmp(x, x_out));
    ASSERT_EQ(0, BN_cmp(y, y_out));

    BN_free(x);
    BN_free(y);
    BN_free(x_out);
    BN_free(y_out);
  }

  EC_GROUP_free(group);
}

TEST(EcPointTest, SetGetAffineCoordinatesGFp) {
  EC_GROUP* group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
  ASSERT_NE(group, nullptr);

  for (const TestVector& v : testVectors()) {
    auto x_bytes = v.x();
    auto y_bytes = v.y();

    BIGNUM* x =
        BN_bin2bn(x_bytes.data(), static_cast<int>(x_bytes.size()), nullptr);
    BIGNUM* y =
        BN_bin2bn(y_bytes.data(), static_cast<int>(y_bytes.size()), nullptr);
    ASSERT_NE(x, nullptr);
    ASSERT_NE(y, nullptr);

    auto point = EcPoint(group);
    ASSERT_TRUE(point.setAffineCoordinatesGFp(group, x, y, nullptr));

    BIGNUM* x_out = BN_new();
    BIGNUM* y_out = BN_new();
    ASSERT_TRUE(point.getAffineCoordinatesGFp(group, x_out, y_out, nullptr));

    ASSERT_EQ(0, BN_cmp(x, x_out));
    ASSERT_EQ(0, BN_cmp(y, y_out));

    BN_free(x);
    BN_free(y);
    BN_free(x_out);
    BN_free(y_out);
  }

  EC_GROUP_free(group);
}

TEST(EcPointTest, Point2Oct) {
  EC_GROUP* group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
  ASSERT_NE(group, nullptr);

  for (const TestVector& v : testVectors()) {
    auto x_bytes = v.x();
    auto y_bytes = v.y();

    BIGNUM* x =
        BN_bin2bn(x_bytes.data(), static_cast<int>(x_bytes.size()), nullptr);
    BIGNUM* y =
        BN_bin2bn(y_bytes.data(), static_cast<int>(y_bytes.size()), nullptr);
    ASSERT_NE(x, nullptr);
    ASSERT_NE(y, nullptr);

    auto point = EcPoint(group);
    ASSERT_TRUE(point.setAffineCoordinates(group, x, y, nullptr));

    // Test uncompressed format
    std::vector<uint8_t> uncompressed(65);
    size_t len = point.point2oct(
        group, POINT_CONVERSION_UNCOMPRESSED, uncompressed, nullptr);
    ASSERT_EQ(65, len);
    ASSERT_EQ(hex::fromBytes(uncompressed), v.uncompressed_hex);

    // Test compressed format
    std::vector<uint8_t> compressed(33);
    len = point.point2oct(
        group, POINT_CONVERSION_COMPRESSED, compressed, nullptr);
    ASSERT_EQ(33, len);
    ASSERT_EQ(hex::fromBytes(compressed), v.compressed_hex);

    BN_free(x);
    BN_free(y);
  }

  EC_GROUP_free(group);
}

TEST(EcPointTest, Oct2Point) {
  EC_GROUP* group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
  ASSERT_NE(group, nullptr);

  for (const TestVector& v : testVectors()) {
    auto uncompressed_bytes = v.uncompressed();
    auto compressed_bytes = v.compressed();

    // Test uncompressed format
    {
      auto point = EcPoint(group);
      ASSERT_TRUE(point.oct2point(group, uncompressed_bytes, nullptr));

      std::vector<uint8_t> output(65);
      size_t len = point.point2oct(
          group, POINT_CONVERSION_UNCOMPRESSED, output, nullptr);
      ASSERT_EQ(65, len);
      ASSERT_EQ(hex::fromBytes(output), v.uncompressed_hex);
    }

    // Test compressed format
    {
      auto point = EcPoint(group);
      ASSERT_TRUE(point.oct2point(group, compressed_bytes, nullptr));

      std::vector<uint8_t> output(33);
      size_t len =
          point.point2oct(group, POINT_CONVERSION_COMPRESSED, output, nullptr);
      ASSERT_EQ(33, len);
      ASSERT_EQ(hex::fromBytes(output), v.compressed_hex);
    }
  }

  EC_GROUP_free(group);
}

TEST(EcPointTest, Copy) {
  EC_GROUP* group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
  ASSERT_NE(group, nullptr);

  for (const TestVector& v : testVectors()) {
    auto x_bytes = v.x();
    auto y_bytes = v.y();

    BIGNUM* x =
        BN_bin2bn(x_bytes.data(), static_cast<int>(x_bytes.size()), nullptr);
    BIGNUM* y =
        BN_bin2bn(y_bytes.data(), static_cast<int>(y_bytes.size()), nullptr);
    ASSERT_NE(x, nullptr);
    ASSERT_NE(y, nullptr);

    auto point1 = EcPoint(group);
    ASSERT_TRUE(point1.setAffineCoordinates(group, x, y, nullptr));

    auto point2 = EcPoint(group);
    ASSERT_TRUE(point2.copy(point1));

    ASSERT_EQ(0, point1.cmp(group, point2, nullptr));

    BN_free(x);
    BN_free(y);
  }

  EC_GROUP_free(group);
}

TEST(EcPointTest, Dup) {
  EC_GROUP* group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
  ASSERT_NE(group, nullptr);

  for (const TestVector& v : testVectors()) {
    auto x_bytes = v.x();
    auto y_bytes = v.y();

    BIGNUM* x =
        BN_bin2bn(x_bytes.data(), static_cast<int>(x_bytes.size()), nullptr);
    BIGNUM* y =
        BN_bin2bn(y_bytes.data(), static_cast<int>(y_bytes.size()), nullptr);
    ASSERT_NE(x, nullptr);
    ASSERT_NE(y, nullptr);

    auto point1 = EcPoint(group);
    ASSERT_TRUE(point1.setAffineCoordinates(group, x, y, nullptr));

    auto point2 = point1.dup(group);

    ASSERT_EQ(0, point1.cmp(group, point2, nullptr));

    BN_free(x);
    BN_free(y);
  }

  EC_GROUP_free(group);
}

TEST(EcPointTest, Add) {
  EC_GROUP* group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
  ASSERT_NE(group, nullptr);

  const EC_POINT* generator = EC_GROUP_get0_generator(group);
  ASSERT_NE(generator, nullptr);

  // Create point from generator
  auto point1 = EcPoint(EC_POINT_dup(generator, group));

  auto point2 = EcPoint(EC_POINT_dup(generator, group));

  // Add point1 + point2 -> result
  auto result = EcPoint(group);
  ASSERT_TRUE(result.add(group, point1, point2, nullptr));

  // Verify result is not infinity
  ASSERT_FALSE(result.isAtInfinity(group));

  // Verify result is on curve
  ASSERT_TRUE(result.isOnCurve(group, nullptr));

  EC_GROUP_free(group);
}

TEST(EcPointTest, Dbl) {
  EC_GROUP* group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
  ASSERT_NE(group, nullptr);

  const EC_POINT* generator = EC_GROUP_get0_generator(group);
  ASSERT_NE(generator, nullptr);

  auto point = EcPoint(EC_POINT_dup(generator, group));

  auto result = EcPoint(group);
  ASSERT_TRUE(result.dbl(group, point, nullptr));

  // Verify result is not infinity
  ASSERT_FALSE(result.isAtInfinity(group));

  // Verify result is on curve
  ASSERT_TRUE(result.isOnCurve(group, nullptr));

  EC_GROUP_free(group);
}

TEST(EcPointTest, Invert) {
  EC_GROUP* group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
  ASSERT_NE(group, nullptr);

  const EC_POINT* generator = EC_GROUP_get0_generator(group);
  ASSERT_NE(generator, nullptr);

  auto point = EcPoint(EC_POINT_dup(generator, group));

  // Get original y coordinate
  BIGNUM* y_orig = BN_new();
  BIGNUM* x_orig = BN_new();
  ASSERT_TRUE(point.getAffineCoordinates(group, x_orig, y_orig, nullptr));

  // Invert the point
  ASSERT_TRUE(point.invert(group, nullptr));

  // Get inverted y coordinate
  BIGNUM* y_inv = BN_new();
  BIGNUM* x_inv = BN_new();
  ASSERT_TRUE(point.getAffineCoordinates(group, x_inv, y_inv, nullptr));

  // X coordinate should be the same
  ASSERT_EQ(0, BN_cmp(x_orig, x_inv));

  // Y coordinates should be different
  ASSERT_NE(0, BN_cmp(y_orig, y_inv));

  BN_free(x_orig);
  BN_free(y_orig);
  BN_free(x_inv);
  BN_free(y_inv);
  EC_GROUP_free(group);
}

TEST(EcPointTest, SetToInfinity) {
  EC_GROUP* group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
  ASSERT_NE(group, nullptr);

  auto point = EcPoint(group);
  ASSERT_TRUE(point.setToInfinity(group));
  ASSERT_TRUE(point.isAtInfinity(group));

  EC_GROUP_free(group);
}

TEST(EcPointTest, IsOnCurve) {
  EC_GROUP* group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
  ASSERT_NE(group, nullptr);

  const EC_POINT* generator = EC_GROUP_get0_generator(group);
  ASSERT_NE(generator, nullptr);

  auto point = EcPoint(EC_POINT_dup(generator, group));
  ASSERT_TRUE(point.isOnCurve(group, nullptr));

  EC_GROUP_free(group);
}

TEST(EcPointTest, Cmp) {
  EC_GROUP* group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
  ASSERT_NE(group, nullptr);

  const EC_POINT* generator = EC_GROUP_get0_generator(group);
  ASSERT_NE(generator, nullptr);

  auto point1 = EcPoint(EC_POINT_dup(generator, group));
  auto point2 = EcPoint(EC_POINT_dup(generator, group));

  // Same points should compare equal
  ASSERT_EQ(0, point1.cmp(group, point2, nullptr));

  // Double point2, now they should be different
  ASSERT_TRUE(point2.dbl(group, point1, nullptr));
  ASSERT_NE(0, point1.cmp(group, point2, nullptr));

  EC_GROUP_free(group);
}

TEST(EcPointTest, MakeAffine) {
  EC_GROUP* group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
  ASSERT_NE(group, nullptr);

  const EC_POINT* generator = EC_GROUP_get0_generator(group);
  ASSERT_NE(generator, nullptr);

  auto point = EcPoint(EC_POINT_dup(generator, group));
  ASSERT_TRUE(point.makeAffine(group, nullptr));
  ASSERT_TRUE(point.isOnCurve(group, nullptr));

  EC_GROUP_free(group);
}

TEST(EcPointTest, SetCompressedCoordinates) {
  EC_GROUP* group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
  ASSERT_NE(group, nullptr);

  for (const TestVector& v : testVectors()) {
    auto x_bytes = v.x();

    BIGNUM* x =
        BN_bin2bn(x_bytes.data(), static_cast<int>(x_bytes.size()), nullptr);
    ASSERT_NE(x, nullptr);

    // Try with y_bit = 1
    auto point = EcPoint(group);
    ASSERT_TRUE(point.setCompressedCoordinates(group, x, 1, nullptr));
    ASSERT_TRUE(point.isOnCurve(group, nullptr));

    BN_free(x);
  }

  EC_GROUP_free(group);
}

TEST(EcPointTest, ConversionFrom) {
  EC_GROUP* group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
  ASSERT_NE(group, nullptr);

  EcPoint point(group);
  ASSERT_NE(point.get(), nullptr);

  std::unique_ptr<EC_POINT, decltype([](EC_POINT* ptr) { EC_POINT_free(ptr); })>
      ec_point = std::move(point);
  ASSERT_NE(ec_point.get(), nullptr);

  EC_GROUP_free(group);
}

TEST(EcPointTest, ConversionTo) {
  EC_GROUP* group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
  ASSERT_NE(group, nullptr);

  std::unique_ptr<EC_POINT, decltype([](EC_POINT* ptr) { EC_POINT_free(ptr); })>
      ec_point(EC_POINT_new(group));
  EcPoint point(std::move(ec_point));
  ASSERT_NE(point.get(), nullptr);

  EC_GROUP_free(group);
}

TEST(EcPointTest, CallMethod) {
  EC_GROUP* group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
  ASSERT_NE(group, nullptr);

  const EC_POINT* generator = EC_GROUP_get0_generator(group);
  ASSERT_NE(generator, nullptr);

  auto point1 = EcPoint(EC_POINT_dup(generator, group));
  auto point2 = EcPoint(group);

  // Use call() to invoke EC_POINT_copy
  ASSERT_EQ(1, point2.call(EC_POINT_copy, point1.get()));
  ASSERT_EQ(0, point1.cmp(group, point2, nullptr));

  EC_GROUP_free(group);
}

} // namespace meta_crypto::osslpp
