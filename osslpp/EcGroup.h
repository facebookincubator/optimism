// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <openssl/ec.h>
#include <openssl/ossl_typ.h>
#include <stddef.h>
#include <memory>
#include <utility>
#include "meta_crypto/util/Port.h"

#include "meta_crypto/osslpp/smartpointers/EcGroup.h"

namespace meta_crypto::osslpp {
class EcGroup {
 public:
  // Ergonomic APIs
  //
  // Prefer to call these APIs when possible.
  EcGroup() noexcept : group_(nullptr) {}

  // Group creation
  bool newFromMethod(const EC_METHOD* meth) noexcept;
  bool newByCurveName(int nid) noexcept;
  bool newCurveGFp(
      const BIGNUM* p,
      const BIGNUM* a,
      const BIGNUM* b,
      BN_CTX* ctx) noexcept;
  bool newFromEcparameters(const ECPARAMETERS* params) noexcept;
  bool newFromEcpkparameters(const ECPKPARAMETERS* params) noexcept;

  // Curve operations
  bool setCurve(
      const BIGNUM* p,
      const BIGNUM* a,
      const BIGNUM* b,
      BN_CTX* ctx) noexcept;
  bool getCurve(BIGNUM* p, BIGNUM* a, BIGNUM* b, BN_CTX* ctx) const noexcept;
  bool setCurveGFp(
      const BIGNUM* p,
      const BIGNUM* a,
      const BIGNUM* b,
      BN_CTX* ctx) noexcept;
  bool getCurveGFp(BIGNUM* p, BIGNUM* a, BIGNUM* b, BN_CTX* ctx) const noexcept;

  // Generator operations
  bool setGenerator(
      const EC_POINT* generator,
      const BIGNUM* order,
      const BIGNUM* cofactor) noexcept;
  const EC_POINT* get0Generator() const noexcept;

  // Order and cofactor operations
  bool getOrder(BIGNUM* order, BN_CTX* ctx) const noexcept;
  const BIGNUM* get0Order() const noexcept;
  int orderBits() const noexcept;
  bool getCofactor(BIGNUM* cofactor, BN_CTX* ctx) const noexcept;
  const BIGNUM* get0Cofactor() const noexcept;

  // Curve properties
  void setCurveName(int nid) noexcept;
  int getCurveName() const noexcept;
  void setAsn1Flag(int flag) noexcept;
  int getAsn1Flag() const noexcept;
  void setPointConversionForm(point_conversion_form_t form) noexcept;
  point_conversion_form_t getPointConversionForm() const noexcept;
  int getDegree() const noexcept;

  // Seed operations
  unsigned char* get0Seed() const noexcept;
  size_t getSeedLen() const noexcept;
  size_t setSeed(const unsigned char* seed, size_t len) noexcept;

  // Validation operations
  bool check(BN_CTX* ctx) const noexcept;
  bool checkDiscriminant(BN_CTX* ctx) const noexcept;

  // Comparison
  int cmp(const EcGroup& other, BN_CTX* ctx) const noexcept;

  // Method
  const EC_METHOD* methodOf() const noexcept;

  // Montgomery data
  BN_MONT_CTX* getMontData() const noexcept;

  // Precomputation
  bool precomputeMult(BN_CTX* ctx) noexcept;
  bool havePrecomputeMult() const noexcept;

  // Basis type
  int getBasisType() const noexcept;

  // Copy and duplicate
  bool copy(const EcGroup& src) noexcept;
  EcGroup dup() const noexcept;

  // DER encoding/decoding
  bool d2iECPKParameters(const unsigned char** in, long len) noexcept;
  int i2dECPKParameters(unsigned char** out) const noexcept;

  // Ecparameters
  ECPARAMETERS* getEcparameters(ECPARAMETERS* params) const noexcept;
  ECPKPARAMETERS* getEcpkparameters(ECPKPARAMETERS* params) const noexcept;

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

  EC_GROUP* get() const noexcept {
    return group_.get();
  }

  EC_GROUP* get_const_correct() noexcept {
    return group_.get();
  }

  const EC_GROUP* get_const_correct() const noexcept {
    return group_.get();
  }

  // Compatibility APIs
  //
  // These APIs can be used to convert to/from other openssl smart pointers.
  explicit EcGroup(UniquePtr<EC_GROUP> group) noexcept
      : group_(std::move(group)) {}

  template <class Deleter>
  explicit EcGroup(std::unique_ptr<EC_GROUP, Deleter> group) noexcept
      : group_(UniquePtr<EC_GROUP>(group.release())) {}

  operator UniquePtr<EC_GROUP>() && noexcept {
    return std::move(group_);
  }

  template <class Deleter>
  operator std::unique_ptr<EC_GROUP, Deleter>() && noexcept {
    return std::unique_ptr<EC_GROUP, Deleter>(group_.release());
  }

  explicit EcGroup(EC_GROUP* ecgroup) noexcept
      : group_(UniquePtr<EC_GROUP>(ecgroup)) {}

 private:
  UniquePtr<EC_GROUP> group_;
};
} // namespace meta_crypto::osslpp
