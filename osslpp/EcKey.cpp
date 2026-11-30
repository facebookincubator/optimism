// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "meta_crypto/osslpp/EcKey.h"

#include <openssl/ec.h>

namespace meta_crypto::osslpp {

EcKey EcKey::newByCurveName(int nid) noexcept {
  return EcKey(EC_KEY_new_by_curve_name(nid));
}

bool EcKey::generateKey() noexcept {
  return EC_KEY_generate_key(ecKey_.get()) == 1;
}

bool EcKey::checkKey() const noexcept {
  return EC_KEY_check_key(ecKey_.get()) == 1;
}

bool EcKey::canSign() const noexcept {
  return EC_KEY_can_sign(ecKey_.get()) == 1;
}

bool EcKey::upRef() noexcept {
  return EC_KEY_up_ref(ecKey_.get()) == 1;
}

const EC_GROUP* EcKey::getGroup() const noexcept {
  return EC_KEY_get0_group(ecKey_.get());
}

bool EcKey::setGroup(const EC_GROUP* group) noexcept {
  return EC_KEY_set_group(ecKey_.get(), group) == 1;
}

const BIGNUM* EcKey::getPrivateKey() const noexcept {
  return EC_KEY_get0_private_key(ecKey_.get());
}

bool EcKey::setPrivateKey(const BIGNUM* prv) noexcept {
  return EC_KEY_set_private_key(ecKey_.get(), prv) == 1;
}

const EC_POINT* EcKey::getPublicKey() const noexcept {
  return EC_KEY_get0_public_key(ecKey_.get());
}

bool EcKey::setPublicKey(const EC_POINT* pub) noexcept {
  return EC_KEY_set_public_key(ecKey_.get(), pub) == 1;
}

bool EcKey::setPublicKeyAffineCoordinates(BIGNUM* x, BIGNUM* y) noexcept {
  return EC_KEY_set_public_key_affine_coordinates(ecKey_.get(), x, y) == 1;
}

int EcKey::getFlags() const noexcept {
  return EC_KEY_get_flags(ecKey_.get());
}

void EcKey::setFlags(int flags) noexcept {
  EC_KEY_set_flags(ecKey_.get(), flags);
}

void EcKey::clearFlags(int flags) noexcept {
  EC_KEY_clear_flags(ecKey_.get(), flags);
}

unsigned int EcKey::getEncFlags() const noexcept {
  return EC_KEY_get_enc_flags(ecKey_.get());
}

void EcKey::setEncFlags(unsigned int flags) noexcept {
  EC_KEY_set_enc_flags(ecKey_.get(), flags);
}

point_conversion_form_t EcKey::getConvForm() const noexcept {
  return EC_KEY_get_conv_form(ecKey_.get());
}

void EcKey::setConvForm(point_conversion_form_t cform) noexcept {
  EC_KEY_set_conv_form(ecKey_.get(), cform);
}

void EcKey::setAsn1Flag(int asn1_flag) noexcept {
  EC_KEY_set_asn1_flag(ecKey_.get(), asn1_flag);
}

bool EcKey::setExData(int idx, void* arg) noexcept {
  return EC_KEY_set_ex_data(ecKey_.get(), idx, arg) == 1;
}

void* EcKey::getExData(int idx) const noexcept {
  return EC_KEY_get_ex_data(ecKey_.get(), idx);
}

bool EcKey::precomputeMult(BN_CTX* ctx) noexcept {
  return EC_KEY_precompute_mult(ecKey_.get(), ctx) == 1;
}

ENGINE* EcKey::getEngine() const noexcept {
  return EC_KEY_get0_engine(ecKey_.get());
}

const EC_KEY_METHOD* EcKey::getMethod() const noexcept {
  return EC_KEY_get_method(ecKey_.get());
}

bool EcKey::setMethod(const EC_KEY_METHOD* meth) noexcept {
  return EC_KEY_set_method(ecKey_.get(), meth) == 1;
}

int EcKey::decodedFromExplicitParams() const noexcept {
  return EC_KEY_decoded_from_explicit_params(ecKey_.get());
}

size_t EcKey::key2buf(point_conversion_form_t form, uint8_t** pbuf, BN_CTX* ctx)
    const noexcept {
  return EC_KEY_key2buf(ecKey_.get(), form, pbuf, ctx);
}

bool EcKey::oct2key(std::span<const uint8_t> buf, BN_CTX* ctx) noexcept {
  return oct2key(buf.data(), buf.size(), ctx);
}

bool EcKey::oct2key(const uint8_t* buf, size_t len, BN_CTX* ctx) noexcept {
  return EC_KEY_oct2key(ecKey_.get(), buf, len, ctx) == 1;
}

bool EcKey::oct2priv(std::span<const uint8_t> buf) noexcept {
  return oct2priv(buf.data(), buf.size());
}

bool EcKey::oct2priv(const uint8_t* buf, size_t len) noexcept {
  return EC_KEY_oct2priv(ecKey_.get(), buf, len) == 1;
}

size_t EcKey::priv2oct(std::span<uint8_t> buf) const noexcept {
  return priv2oct(buf.data(), buf.size());
}

size_t EcKey::priv2oct(uint8_t* buf, size_t len) const noexcept {
  return EC_KEY_priv2oct(ecKey_.get(), buf, len);
}

size_t EcKey::priv2buf(uint8_t** pbuf) const noexcept {
  return EC_KEY_priv2buf(ecKey_.get(), pbuf);
}

int EcKey::i2dECPrivateKey(uint8_t** out) noexcept {
  return ::i2d_ECPrivateKey(ecKey_.get(), out);
}

EcKey EcKey::d2iECPrivateKey(const uint8_t** in, long len) noexcept {
  EC_KEY* key = ::d2i_ECPrivateKey(nullptr, in, len);
  return EcKey(key);
}

int EcKey::i2dECParameters(uint8_t** out) noexcept {
  return ::i2d_ECParameters(ecKey_.get(), out);
}

EcKey EcKey::d2iECParameters(const uint8_t** in, long len) noexcept {
  EC_KEY* key = ::d2i_ECParameters(nullptr, in, len);
  return EcKey(key);
}

int EcKey::i2oECPublicKey(uint8_t** out) const noexcept {
  return ::i2o_ECPublicKey(ecKey_.get(), out);
}

EcKey EcKey::o2iECPublicKey(const uint8_t** in, long len) noexcept {
  EC_KEY* key = ::o2i_ECPublicKey(nullptr, in, len);
  return EcKey(key);
}

int EcKey::ecdsaSign(
    int type,
    std::span<const uint8_t> dgst,
    std::span<uint8_t> sig,
    uint32_t* siglen) noexcept {
  return ecdsaSign(
      type, dgst.data(), static_cast<int>(dgst.size()), sig.data(), siglen);
}

int EcKey::ecdsaSign(
    int type,
    const uint8_t* dgst,
    int dgstlen,
    uint8_t* sig,
    uint32_t* siglen) noexcept {
  return ECDSA_sign(type, dgst, dgstlen, sig, siglen, ecKey_.get());
}

int EcKey::ecdsaVerify(
    int type,
    std::span<const uint8_t> dgst,
    std::span<const uint8_t> sig) noexcept {
  return ecdsaVerify(
      type,
      dgst.data(),
      static_cast<int>(dgst.size()),
      sig.data(),
      static_cast<int>(sig.size()));
}

int EcKey::ecdsaVerify(
    int type,
    const uint8_t* dgst,
    int dgstlen,
    const uint8_t* sig,
    int siglen) noexcept {
  return ECDSA_verify(type, dgst, dgstlen, sig, siglen, ecKey_.get());
}

ECDSA_SIG* EcKey::ecdsaDoSign(std::span<const uint8_t> dgst) noexcept {
  return ecdsaDoSign(dgst.data(), static_cast<int>(dgst.size()));
}

ECDSA_SIG* EcKey::ecdsaDoSign(const uint8_t* dgst, int dgst_len) noexcept {
  return ECDSA_do_sign(dgst, dgst_len, ecKey_.get());
}

bool EcKey::ecdsaDoVerify(
    std::span<const uint8_t> dgst,
    const ECDSA_SIG* sig) noexcept {
  return ecdsaDoVerify(dgst.data(), static_cast<int>(dgst.size()), sig);
}

bool EcKey::ecdsaDoVerify(
    const uint8_t* dgst,
    int dgst_len,
    const ECDSA_SIG* sig) noexcept {
  return ECDSA_do_verify(dgst, dgst_len, sig, ecKey_.get()) == 1;
}

int EcKey::ecdsaSize() const noexcept {
  return ECDSA_size(ecKey_.get());
}

bool EcKey::ecdsaSignSetup(BN_CTX* ctx, BIGNUM** kinv, BIGNUM** rp) noexcept {
  return ECDSA_sign_setup(ecKey_.get(), ctx, kinv, rp) == 1;
}

int EcKey::ecdhComputeKey(
    void* out,
    size_t outlen,
    const EC_POINT* pub_key,
    void* (*KDF)(const void*, size_t, void*, size_t*)) noexcept {
  return ECDH_compute_key(out, outlen, pub_key, ecKey_.get(), KDF);
}

EcKey EcKey::dup() const noexcept {
  EC_KEY* dup_key = EC_KEY_dup(ecKey_.get());
  return EcKey(dup_key);
}

bool EcKey::copy(const EcKey& src) noexcept {
  return EC_KEY_copy(ecKey_.get(), src.get()) != nullptr;
}

} // namespace meta_crypto::osslpp
