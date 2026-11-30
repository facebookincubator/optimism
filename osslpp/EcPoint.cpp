// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "meta_crypto/osslpp/EcPoint.h"

#include <openssl/ec.h>

namespace meta_crypto::osslpp {

EcPoint::EcPoint(const EC_GROUP* group) noexcept
    : point_(UniquePtr<EC_POINT>(EC_POINT_new(group))) {}

bool EcPoint::copy(const EcPoint& src) noexcept {
  return 1 == EC_POINT_copy(point_.get(), src.point_.get());
}

bool EcPoint::setToInfinity(const EC_GROUP* group) noexcept {
  return 1 == EC_POINT_set_to_infinity(group, point_.get());
}

bool EcPoint::setJprojectiveCoordinatesGFp(
    const EC_GROUP* group,
    const BIGNUM* x,
    const BIGNUM* y,
    const BIGNUM* z,
    BN_CTX* ctx) noexcept {
  return 1 ==
      EC_POINT_set_Jprojective_coordinates_GFp(
             group, point_.get(), x, y, z, ctx);
}

bool EcPoint::getJprojectiveCoordinatesGFp(
    const EC_GROUP* group,
    BIGNUM* x,
    BIGNUM* y,
    BIGNUM* z,
    BN_CTX* ctx) const noexcept {
  return 1 ==
      EC_POINT_get_Jprojective_coordinates_GFp(
             group, point_.get(), x, y, z, ctx);
}

bool EcPoint::setAffineCoordinates(
    const EC_GROUP* group,
    const BIGNUM* x,
    const BIGNUM* y,
    BN_CTX* ctx) noexcept {
  return 1 == EC_POINT_set_affine_coordinates(group, point_.get(), x, y, ctx);
}

bool EcPoint::getAffineCoordinates(
    const EC_GROUP* group,
    BIGNUM* x,
    BIGNUM* y,
    BN_CTX* ctx) const noexcept {
  return 1 == EC_POINT_get_affine_coordinates(group, point_.get(), x, y, ctx);
}

bool EcPoint::setAffineCoordinatesGFp(
    const EC_GROUP* group,
    const BIGNUM* x,
    const BIGNUM* y,
    BN_CTX* ctx) noexcept {
  return 1 ==
      EC_POINT_set_affine_coordinates_GFp(group, point_.get(), x, y, ctx);
}

bool EcPoint::getAffineCoordinatesGFp(
    const EC_GROUP* group,
    BIGNUM* x,
    BIGNUM* y,
    BN_CTX* ctx) const noexcept {
  return 1 ==
      EC_POINT_get_affine_coordinates_GFp(group, point_.get(), x, y, ctx);
}

bool EcPoint::setCompressedCoordinates(
    const EC_GROUP* group,
    const BIGNUM* x,
    int y_bit,
    BN_CTX* ctx) noexcept {
  return 1 ==
      EC_POINT_set_compressed_coordinates(group, point_.get(), x, y_bit, ctx);
}

bool EcPoint::setCompressedCoordinatesGFp(
    const EC_GROUP* group,
    const BIGNUM* x,
    int y_bit,
    BN_CTX* ctx) noexcept {
  return 1 ==
      EC_POINT_set_compressed_coordinates_GFp(
             group, point_.get(), x, y_bit, ctx);
}

size_t EcPoint::point2oct(
    const EC_GROUP* group,
    point_conversion_form_t form,
    unsigned char* buf,
    size_t len,
    BN_CTX* ctx) const noexcept {
  return EC_POINT_point2oct(group, point_.get(), form, buf, len, ctx);
}

size_t EcPoint::point2oct(
    const EC_GROUP* group,
    point_conversion_form_t form,
    std::span<uint8_t> buf,
    BN_CTX* ctx) const noexcept {
  return point2oct(group, form, buf.data(), buf.size(), ctx);
}

bool EcPoint::oct2point(
    const EC_GROUP* group,
    const unsigned char* buf,
    size_t len,
    BN_CTX* ctx) noexcept {
  return 1 == EC_POINT_oct2point(group, point_.get(), buf, len, ctx);
}

bool EcPoint::oct2point(
    const EC_GROUP* group,
    std::span<const uint8_t> buf,
    BN_CTX* ctx) noexcept {
  return oct2point(group, buf.data(), buf.size(), ctx);
}

size_t EcPoint::point2buf(
    const EC_GROUP* group,
    point_conversion_form_t form,
    unsigned char** pbuf,
    BN_CTX* ctx) const noexcept {
  return EC_POINT_point2buf(group, point_.get(), form, pbuf, ctx);
}

BIGNUM* EcPoint::point2bn(
    const EC_GROUP* group,
    point_conversion_form_t form,
    BIGNUM* bn,
    BN_CTX* ctx) const noexcept {
  return EC_POINT_point2bn(group, point_.get(), form, bn, ctx);
}

bool EcPoint::bn2point(
    const EC_GROUP* group,
    const BIGNUM* bn,
    BN_CTX* ctx) noexcept {
  return nullptr != EC_POINT_bn2point(group, bn, point_.get(), ctx);
}

char* EcPoint::point2hex(
    const EC_GROUP* group,
    point_conversion_form_t form,
    BN_CTX* ctx) const noexcept {
  return EC_POINT_point2hex(group, point_.get(), form, ctx);
}

bool EcPoint::hex2point(
    const EC_GROUP* group,
    const char* hex,
    BN_CTX* ctx) noexcept {
  return nullptr != EC_POINT_hex2point(group, hex, point_.get(), ctx);
}

bool EcPoint::add(
    const EC_GROUP* group,
    const EcPoint& a,
    const EcPoint& b,
    BN_CTX* ctx) noexcept {
  return 1 ==
      EC_POINT_add(group, point_.get(), a.point_.get(), b.point_.get(), ctx);
}

bool EcPoint::dbl(
    const EC_GROUP* group,
    const EcPoint& a,
    BN_CTX* ctx) noexcept {
  return 1 == EC_POINT_dbl(group, point_.get(), a.point_.get(), ctx);
}

bool EcPoint::invert(const EC_GROUP* group, BN_CTX* ctx) noexcept {
  return 1 == EC_POINT_invert(group, point_.get(), ctx);
}

bool EcPoint::isAtInfinity(const EC_GROUP* group) const noexcept {
  return 1 == EC_POINT_is_at_infinity(group, point_.get());
}

bool EcPoint::isOnCurve(const EC_GROUP* group, BN_CTX* ctx) const noexcept {
  return 1 == EC_POINT_is_on_curve(group, point_.get(), ctx);
}

int EcPoint::cmp(const EC_GROUP* group, const EcPoint& b, BN_CTX* ctx)
    const noexcept {
  return EC_POINT_cmp(group, point_.get(), b.point_.get(), ctx);
}

bool EcPoint::makeAffine(const EC_GROUP* group, BN_CTX* ctx) noexcept {
  return 1 == EC_POINT_make_affine(group, point_.get(), ctx);
}

bool EcPoint::mul(
    const EC_GROUP* group,
    const BIGNUM* n,
    const EcPoint* q,
    const BIGNUM* m,
    BN_CTX* ctx) noexcept {
  return 1 ==
      EC_POINT_mul(
             group, point_.get(), n, q ? q->point_.get() : nullptr, m, ctx);
}

const EC_METHOD* EcPoint::methodOf() const noexcept {
  return EC_POINT_method_of(point_.get());
}

EcPoint EcPoint::dup(const EC_GROUP* group) const noexcept {
  EC_POINT* duped = EC_POINT_dup(point_.get(), group);
  if (!duped) {
    return EcPoint();
  }
  return EcPoint(duped);
}

} // namespace meta_crypto::osslpp
