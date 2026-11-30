// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "meta_crypto/osslpp/Dsa.h"

#include <openssl/dsa.h>

namespace meta_crypto::osslpp {

bool Dsa::upRef() noexcept {
  return DSA_up_ref(dsa_.get()) == 1;
}

int Dsa::size() const noexcept {
  return DSA_size(dsa_.get());
}

int Dsa::bits() const noexcept {
  return DSA_bits(dsa_.get());
}

int Dsa::securityBits() const noexcept {
  return DSA_security_bits(dsa_.get());
}

bool Dsa::signSetup(BN_CTX* ctx_in, BIGNUM** kinvp, BIGNUM** rp) noexcept {
  return DSA_sign_setup(dsa_.get(), ctx_in, kinvp, rp) == 1;
}

bool Dsa::sign(
    int type,
    std::span<const uint8_t> dgst,
    std::span<uint8_t> sig,
    uint32_t* siglen) noexcept {
  return sign(type, dgst.data(), dgst.size(), sig.data(), siglen);
}

bool Dsa::sign(
    int type,
    const uint8_t* dgst,
    size_t dgst_len,
    uint8_t* sig,
    uint32_t* siglen) noexcept {
  return DSA_sign(
             type, dgst, static_cast<int>(dgst_len), sig, siglen, dsa_.get()) ==
      1;
}

bool Dsa::verify(
    int type,
    std::span<const uint8_t> dgst,
    std::span<const uint8_t> sig) noexcept {
  return verify(type, dgst.data(), dgst.size(), sig.data(), sig.size());
}

bool Dsa::verify(
    int type,
    const uint8_t* dgst,
    size_t dgst_len,
    const uint8_t* sig,
    size_t sig_len) noexcept {
  return DSA_verify(
             type,
             dgst,
             static_cast<int>(dgst_len),
             sig,
             static_cast<int>(sig_len),
             dsa_.get()) == 1;
}

DSA_SIG* Dsa::doSign(std::span<const uint8_t> dgst) noexcept {
  return doSign(dgst.data(), dgst.size());
}

DSA_SIG* Dsa::doSign(const uint8_t* dgst, size_t dlen) noexcept {
  return DSA_do_sign(dgst, static_cast<int>(dlen), dsa_.get());
}

bool Dsa::doVerify(std::span<const uint8_t> dgst, DSA_SIG* sig) noexcept {
  return doVerify(dgst.data(), dgst.size(), sig);
}

bool Dsa::doVerify(
    const uint8_t* dgst,
    size_t dgst_len,
    DSA_SIG* sig) noexcept {
  return DSA_do_verify(dgst, static_cast<int>(dgst_len), sig, dsa_.get()) == 1;
}

bool Dsa::generateParametersEx(
    int bits,
    std::span<const uint8_t> seed,
    int* counter_ret,
    unsigned long* h_ret,
    BN_GENCB* cb) noexcept {
  return generateParametersEx(
      bits, seed.data(), seed.size(), counter_ret, h_ret, cb);
}

bool Dsa::generateParametersEx(
    int bits,
    const uint8_t* seed,
    size_t seed_len,
    int* counter_ret,
    unsigned long* h_ret,
    BN_GENCB* cb) noexcept {
  return DSA_generate_parameters_ex(
             dsa_.get(),
             bits,
             seed,
             static_cast<int>(seed_len),
             counter_ret,
             h_ret,
             cb) == 1;
}

bool Dsa::generateKey() noexcept {
  return DSA_generate_key(dsa_.get()) == 1;
}

bool Dsa::setMethod(const DSA_METHOD* meth) noexcept {
  return DSA_set_method(dsa_.get(), meth) == 1;
}

const DSA_METHOD* Dsa::getMethod() const noexcept {
  return DSA_get_method(dsa_.get());
}

void Dsa::getPqg(const BIGNUM** p, const BIGNUM** q, const BIGNUM** g)
    const noexcept {
  DSA_get0_pqg(dsa_.get(), p, q, g);
}

bool Dsa::setPqg(BIGNUM* p, BIGNUM* q, BIGNUM* g) noexcept {
  return DSA_set0_pqg(dsa_.get(), p, q, g) == 1;
}

void Dsa::getKey(const BIGNUM** pub_key, const BIGNUM** priv_key)
    const noexcept {
  DSA_get0_key(dsa_.get(), pub_key, priv_key);
}

bool Dsa::setKey(BIGNUM* pub_key, BIGNUM* priv_key) noexcept {
  return DSA_set0_key(dsa_.get(), pub_key, priv_key) == 1;
}

const BIGNUM* Dsa::getP() const noexcept {
  return DSA_get0_p(dsa_.get());
}

const BIGNUM* Dsa::getQ() const noexcept {
  return DSA_get0_q(dsa_.get());
}

const BIGNUM* Dsa::getG() const noexcept {
  return DSA_get0_g(dsa_.get());
}

const BIGNUM* Dsa::getPubKey() const noexcept {
  return DSA_get0_pub_key(dsa_.get());
}

const BIGNUM* Dsa::getPrivKey() const noexcept {
  return DSA_get0_priv_key(dsa_.get());
}

void Dsa::clearFlags(int flags) noexcept {
  DSA_clear_flags(dsa_.get(), flags);
}

int Dsa::testFlags(int flags) const noexcept {
  return DSA_test_flags(dsa_.get(), flags);
}

void Dsa::setFlags(int flags) noexcept {
  DSA_set_flags(dsa_.get(), flags);
}

ENGINE* Dsa::getEngine() noexcept {
  return DSA_get0_engine(dsa_.get());
}

bool Dsa::setExData(int idx, void* arg) noexcept {
  return DSA_set_ex_data(dsa_.get(), idx, arg) == 1;
}

void* Dsa::getExData(int idx) const noexcept {
  return DSA_get_ex_data(dsa_.get(), idx);
}

Dsa Dsa::copy() const noexcept {
  DSA* dup = DSAparams_dup(dsa_.get());
  if (dup == nullptr) {
    return Dsa(nullptr);
  }
  return Dsa(dup);
}

} // namespace meta_crypto::osslpp
