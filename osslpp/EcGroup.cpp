// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "meta_crypto/osslpp/EcGroup.h"

#include <openssl/ec.h>

namespace meta_crypto::osslpp {

bool EcGroup::newFromMethod(const EC_METHOD* meth) noexcept {
  EC_GROUP* new_group = EC_GROUP_new(meth);
  if (new_group == nullptr) {
    return false;
  }
  group_ = UniquePtr<EC_GROUP>(new_group);
  return true;
}

bool EcGroup::newByCurveName(int nid) noexcept {
  EC_GROUP* new_group = EC_GROUP_new_by_curve_name(nid);
  if (new_group == nullptr) {
    return false;
  }
  group_ = UniquePtr<EC_GROUP>(new_group);
  return true;
}

bool EcGroup::newCurveGFp(
    const BIGNUM* p,
    const BIGNUM* a,
    const BIGNUM* b,
    BN_CTX* ctx) noexcept {
  EC_GROUP* new_group = EC_GROUP_new_curve_GFp(p, a, b, ctx);
  if (new_group == nullptr) {
    return false;
  }
  group_ = UniquePtr<EC_GROUP>(new_group);
  return true;
}

bool EcGroup::newFromEcparameters(const ECPARAMETERS* params) noexcept {
  EC_GROUP* new_group = EC_GROUP_new_from_ecparameters(params);
  if (new_group == nullptr) {
    return false;
  }
  group_ = UniquePtr<EC_GROUP>(new_group);
  return true;
}

bool EcGroup::newFromEcpkparameters(const ECPKPARAMETERS* params) noexcept {
  EC_GROUP* new_group = EC_GROUP_new_from_ecpkparameters(params);
  if (new_group == nullptr) {
    return false;
  }
  group_ = UniquePtr<EC_GROUP>(new_group);
  return true;
}

bool EcGroup::setCurve(
    const BIGNUM* p,
    const BIGNUM* a,
    const BIGNUM* b,
    BN_CTX* ctx) noexcept {
  if (group_.get() == nullptr) {
    return false;
  }
  return EC_GROUP_set_curve(group_.get(), p, a, b, ctx) == 1;
}

bool EcGroup::getCurve(BIGNUM* p, BIGNUM* a, BIGNUM* b, BN_CTX* ctx)
    const noexcept {
  if (group_.get() == nullptr) {
    return false;
  }
  return EC_GROUP_get_curve(group_.get(), p, a, b, ctx) == 1;
}

bool EcGroup::setCurveGFp(
    const BIGNUM* p,
    const BIGNUM* a,
    const BIGNUM* b,
    BN_CTX* ctx) noexcept {
  if (group_.get() == nullptr) {
    return false;
  }
  return EC_GROUP_set_curve_GFp(group_.get(), p, a, b, ctx) == 1;
}

bool EcGroup::getCurveGFp(BIGNUM* p, BIGNUM* a, BIGNUM* b, BN_CTX* ctx)
    const noexcept {
  if (group_.get() == nullptr) {
    return false;
  }
  return EC_GROUP_get_curve_GFp(group_.get(), p, a, b, ctx) == 1;
}

bool EcGroup::setGenerator(
    const EC_POINT* generator,
    const BIGNUM* order,
    const BIGNUM* cofactor) noexcept {
  if (group_.get() == nullptr) {
    return false;
  }
  return EC_GROUP_set_generator(group_.get(), generator, order, cofactor) == 1;
}

const EC_POINT* _Nullable EcGroup::get0Generator() const noexcept {
  if (group_.get() == nullptr) {
    return nullptr;
  }
  return EC_GROUP_get0_generator(group_.get());
}

bool EcGroup::getOrder(BIGNUM* order, BN_CTX* ctx) const noexcept {
  if (group_.get() == nullptr) {
    return false;
  }
  return EC_GROUP_get_order(group_.get(), order, ctx) == 1;
}

const BIGNUM* _Nullable EcGroup::get0Order() const noexcept {
  if (group_.get() == nullptr) {
    return nullptr;
  }
  return EC_GROUP_get0_order(group_.get());
}

int EcGroup::orderBits() const noexcept {
  if (group_.get() == nullptr) {
    return 0;
  }
  return EC_GROUP_order_bits(group_.get());
}

bool EcGroup::getCofactor(BIGNUM* cofactor, BN_CTX* ctx) const noexcept {
  if (group_.get() == nullptr) {
    return false;
  }
  return EC_GROUP_get_cofactor(group_.get(), cofactor, ctx) == 1;
}

const BIGNUM* _Nullable EcGroup::get0Cofactor() const noexcept {
  if (group_.get() == nullptr) {
    return nullptr;
  }
  return EC_GROUP_get0_cofactor(group_.get());
}

void EcGroup::setCurveName(int nid) noexcept {
  if (group_.get() != nullptr) {
    EC_GROUP_set_curve_name(group_.get(), nid);
  }
}

int EcGroup::getCurveName() const noexcept {
  if (group_.get() == nullptr) {
    return 0;
  }
  return EC_GROUP_get_curve_name(group_.get());
}

void EcGroup::setAsn1Flag(int flag) noexcept {
  if (group_.get() != nullptr) {
    EC_GROUP_set_asn1_flag(group_.get(), flag);
  }
}

int EcGroup::getAsn1Flag() const noexcept {
  if (group_.get() == nullptr) {
    return 0;
  }
  return EC_GROUP_get_asn1_flag(group_.get());
}

void EcGroup::setPointConversionForm(point_conversion_form_t form) noexcept {
  if (group_.get() != nullptr) {
    EC_GROUP_set_point_conversion_form(group_.get(), form);
  }
}

point_conversion_form_t EcGroup::getPointConversionForm() const noexcept {
  if (group_.get() == nullptr) {
    return static_cast<point_conversion_form_t>(0);
  }
  return EC_GROUP_get_point_conversion_form(group_.get());
}

int EcGroup::getDegree() const noexcept {
  if (group_.get() == nullptr) {
    return 0;
  }
  return EC_GROUP_get_degree(group_.get());
}

unsigned char* _Nullable EcGroup::get0Seed() const noexcept {
  if (group_.get() == nullptr) {
    return nullptr;
  }
  return EC_GROUP_get0_seed(group_.get());
}

size_t EcGroup::getSeedLen() const noexcept {
  if (group_.get() == nullptr) {
    return 0;
  }
  return EC_GROUP_get_seed_len(group_.get());
}

size_t EcGroup::setSeed(const unsigned char* seed, size_t len) noexcept {
  if (group_.get() == nullptr) {
    return 0;
  }
  return EC_GROUP_set_seed(group_.get(), seed, len);
}

bool EcGroup::check(BN_CTX* ctx) const noexcept {
  if (group_.get() == nullptr) {
    return false;
  }
  return EC_GROUP_check(group_.get(), ctx) == 1;
}

bool EcGroup::checkDiscriminant(BN_CTX* ctx) const noexcept {
  if (group_.get() == nullptr) {
    return false;
  }
  return EC_GROUP_check_discriminant(group_.get(), ctx) == 1;
}

int EcGroup::cmp(const EcGroup& other, BN_CTX* ctx) const noexcept {
  if (group_.get() == nullptr || other.group_.get() == nullptr) {
    return -1;
  }
  return EC_GROUP_cmp(group_.get(), other.group_.get(), ctx);
}

const EC_METHOD* _Nullable EcGroup::methodOf() const noexcept {
  if (group_.get() == nullptr) {
    return nullptr;
  }
  return EC_GROUP_method_of(group_.get());
}

BN_MONT_CTX* _Nullable EcGroup::getMontData() const noexcept {
  if (group_.get() == nullptr) {
    return nullptr;
  }
  return EC_GROUP_get_mont_data(group_.get());
}

bool EcGroup::precomputeMult(BN_CTX* ctx) noexcept {
  if (group_.get() == nullptr) {
    return false;
  }
  return EC_GROUP_precompute_mult(group_.get(), ctx) == 1;
}

bool EcGroup::havePrecomputeMult() const noexcept {
  if (group_.get() == nullptr) {
    return false;
  }
  return EC_GROUP_have_precompute_mult(group_.get()) == 1;
}

int EcGroup::getBasisType() const noexcept {
  if (group_.get() == nullptr) {
    return 0;
  }
  return EC_GROUP_get_basis_type(group_.get());
}

bool EcGroup::copy(const EcGroup& src) noexcept {
  if (group_.get() == nullptr || src.group_.get() == nullptr) {
    return false;
  }
  return EC_GROUP_copy(group_.get(), src.group_.get()) == 1;
}

EcGroup EcGroup::dup() const noexcept {
  if (group_.get() == nullptr) {
    return EcGroup(nullptr);
  }
  EC_GROUP* new_group = EC_GROUP_dup(group_.get());
  if (new_group == nullptr) {
    return EcGroup(nullptr);
  }
  return EcGroup(new_group);
}

bool EcGroup::d2iECPKParameters(const unsigned char** in, long len) noexcept {
  EC_GROUP* new_group = d2i_ECPKParameters(nullptr, in, len);
  if (new_group == nullptr) {
    return false;
  }
  group_ = UniquePtr<EC_GROUP>(new_group);
  return true;
}

int EcGroup::i2dECPKParameters(unsigned char** out) const noexcept {
  if (group_.get() == nullptr) {
    return 0;
  }
  return i2d_ECPKParameters(group_.get(), out);
}

ECPARAMETERS* _Nullable EcGroup::getEcparameters(
    ECPARAMETERS* params) const noexcept {
  if (group_.get() == nullptr) {
    return nullptr;
  }
  return EC_GROUP_get_ecparameters(group_.get(), params);
}

ECPKPARAMETERS* _Nullable EcGroup::getEcpkparameters(
    ECPKPARAMETERS* params) const noexcept {
  if (group_.get() == nullptr) {
    return nullptr;
  }
  return EC_GROUP_get_ecpkparameters(group_.get(), params);
}

} // namespace meta_crypto::osslpp
