// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/ossl_typ.h>
#include <stddef.h>
#include <stdint.h>
#include <memory>
#include <span>
#include <utility>

#include "meta_crypto/osslpp/smartpointers/EcPoint.h"

namespace meta_crypto::osslpp {
class EcPoint {
 public:
  // Ergonomic APIs
  //
  // Prefer to call these APIs when possible.
  explicit EcPoint() noexcept : point_(UniquePtr<EC_POINT>(nullptr)) {}
  explicit EcPoint(const EC_GROUP* group) noexcept;

  bool copy(const EcPoint& src) noexcept;

  bool setToInfinity(const EC_GROUP* group) noexcept;

  bool setJprojectiveCoordinatesGFp(
      const EC_GROUP* group,
      const BIGNUM* x,
      const BIGNUM* y,
      const BIGNUM* z,
      BN_CTX* ctx) noexcept;

  bool getJprojectiveCoordinatesGFp(
      const EC_GROUP* group,
      BIGNUM* x,
      BIGNUM* y,
      BIGNUM* z,
      BN_CTX* ctx) const noexcept;

  bool setAffineCoordinates(
      const EC_GROUP* group,
      const BIGNUM* x,
      const BIGNUM* y,
      BN_CTX* ctx) noexcept;

  bool getAffineCoordinates(
      const EC_GROUP* group,
      BIGNUM* x,
      BIGNUM* y,
      BN_CTX* ctx) const noexcept;

  bool setAffineCoordinatesGFp(
      const EC_GROUP* group,
      const BIGNUM* x,
      const BIGNUM* y,
      BN_CTX* ctx) noexcept;

  bool getAffineCoordinatesGFp(
      const EC_GROUP* group,
      BIGNUM* x,
      BIGNUM* y,
      BN_CTX* ctx) const noexcept;

  bool setCompressedCoordinates(
      const EC_GROUP* group,
      const BIGNUM* x,
      int y_bit,
      BN_CTX* ctx) noexcept;

  bool setCompressedCoordinatesGFp(
      const EC_GROUP* group,
      const BIGNUM* x,
      int y_bit,
      BN_CTX* ctx) noexcept;

  size_t point2oct(
      const EC_GROUP* group,
      point_conversion_form_t form,
      unsigned char* buf,
      size_t len,
      BN_CTX* ctx) const noexcept;

  size_t point2oct(
      const EC_GROUP* group,
      point_conversion_form_t form,
      std::span<uint8_t> buf,
      BN_CTX* ctx) const noexcept;

  bool oct2point(
      const EC_GROUP* group,
      const unsigned char* buf,
      size_t len,
      BN_CTX* ctx) noexcept;

  bool oct2point(
      const EC_GROUP* group,
      std::span<const uint8_t> buf,
      BN_CTX* ctx) noexcept;

  size_t point2buf(
      const EC_GROUP* group,
      point_conversion_form_t form,
      unsigned char** pbuf,
      BN_CTX* ctx) const noexcept;

  BIGNUM* point2bn(
      const EC_GROUP* group,
      point_conversion_form_t form,
      BIGNUM* bn,
      BN_CTX* ctx) const noexcept;

  bool bn2point(const EC_GROUP* group, const BIGNUM* bn, BN_CTX* ctx) noexcept;

  char* point2hex(
      const EC_GROUP* group,
      point_conversion_form_t form,
      BN_CTX* ctx) const noexcept;

  bool hex2point(const EC_GROUP* group, const char* hex, BN_CTX* ctx) noexcept;

  bool add(
      const EC_GROUP* group,
      const EcPoint& a,
      const EcPoint& b,
      BN_CTX* ctx) noexcept;

  bool dbl(const EC_GROUP* group, const EcPoint& a, BN_CTX* ctx) noexcept;

  bool invert(const EC_GROUP* group, BN_CTX* ctx) noexcept;

  bool isAtInfinity(const EC_GROUP* group) const noexcept;

  bool isOnCurve(const EC_GROUP* group, BN_CTX* ctx) const noexcept;

  int cmp(const EC_GROUP* group, const EcPoint& b, BN_CTX* ctx) const noexcept;

  bool makeAffine(const EC_GROUP* group, BN_CTX* ctx) noexcept;

  bool mul(
      const EC_GROUP* group,
      const BIGNUM* n,
      const EcPoint* q,
      const BIGNUM* m,
      BN_CTX* ctx) noexcept;

  const EC_METHOD* methodOf() const noexcept;

  EcPoint dup(const EC_GROUP* group) const noexcept;

  // Migration APIs
  //
  // The call and get APIs can be used to directly use openssl APIs.
  // You might use these to call APIs that aren't worthy of having ergonomic
  // variants or as an intermediate stage of migration.
  //
  // Use these APIs as a last resort. Prefer, in order of preference:
  //  - Ergonomic APIs
  //  - call
  //  - get
  template <typename F, typename... Args>
  auto call(F f, Args... args) noexcept {
    return f(get_const_correct(), args...);
  }

  template <typename F, typename... Args>
  auto call(F f, Args... args) const noexcept {
    return f(get_const_correct(), args...);
  }

  EC_POINT* get() const noexcept {
    return point_.get();
  }

  EC_POINT* get_const_correct() noexcept {
    return point_.get();
  }

  const EC_POINT* get_const_correct() const noexcept {
    return point_.get();
  }

  // Compatibility APIs
  //
  // These APIs can be used to convert to/from other openssl smart pointers.
  explicit EcPoint(UniquePtr<EC_POINT> point) noexcept
      : point_(std::move(point)) {}

  template <class Deleter>
  explicit EcPoint(std::unique_ptr<EC_POINT, Deleter> point) noexcept
      : point_(UniquePtr<EC_POINT>(point.release())) {}

  operator UniquePtr<EC_POINT>() && noexcept {
    return std::move(point_);
  }

  template <class Deleter>
  operator std::unique_ptr<EC_POINT, Deleter>() && noexcept {
    return std::unique_ptr<EC_POINT, Deleter>(point_.release());
  }

  explicit EcPoint(EC_POINT* ecpoint) noexcept
      : point_(UniquePtr<EC_POINT>(ecpoint)) {}

 private:
  UniquePtr<EC_POINT> point_;
};
} // namespace meta_crypto::osslpp
