// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "meta_crypto/osslpp/Dh.h"

#include <openssl/dh.h>

namespace meta_crypto::osslpp {

Dh Dh::dup_from(DH* dh) noexcept {
  if (dh == nullptr) {
    return Dh(nullptr);
  }
  if (DH_up_ref(dh) != 1) {
    return Dh(nullptr);
  }
  return Dh(dh);
}

bool Dh::generateParameters(
    int prime_len,
    int generator,
    BN_GENCB* cb) noexcept {
  return DH_generate_parameters_ex(dh_.get(), prime_len, generator, cb) == 1;
}
bool Dh::generateKey() noexcept {
  return DH_generate_key(dh_.get()) == 1;
}
bool Dh::computeKey(
    std::span<uint8_t> key,
    const BIGNUM* pub_key,
    int32_t* key_size) noexcept {
  if (key.size() < size()) {
    return false;
  }
  return computeKey(key.data(), pub_key, key_size);
}
bool Dh::computeKey(
    uint8_t* key,
    const BIGNUM* pub_key,
    int32_t* key_size) noexcept {
  int result = DH_compute_key(key, pub_key, dh_.get());
  if (result < 0) {
    return false;
  }
  *key_size = result;
  return true;
}
bool Dh::computeKeyPadded(
    std::span<uint8_t> key,
    const BIGNUM* pub_key,
    int32_t* key_size) noexcept {
  if (key.size() < size()) {
    return false;
  }
  return computeKeyPadded(key.data(), pub_key, key_size);
}
bool Dh::computeKeyPadded(
    uint8_t* key,
    const BIGNUM* pub_key,
    int32_t* key_size) noexcept {
  int result = DH_compute_key_padded(key, pub_key, dh_.get());
  if (result < 0) {
    return false;
  }
  *key_size = result;
  return true;
}
bool Dh::checkParams(int* ret) noexcept {
  return DH_check_params(dh_.get(), ret) == 1;
}
bool Dh::checkParamsEx() noexcept {
  return DH_check_params_ex(dh_.get()) == 1;
}
bool Dh::check(int* codes) noexcept {
  return DH_check(dh_.get(), codes) == 1;
}
bool Dh::checkEx() noexcept {
  return DH_check_ex(dh_.get()) == 1;
}
bool Dh::checkPubKey(const BIGNUM* pub_key, int* codes) noexcept {
  return DH_check_pub_key(dh_.get(), pub_key, codes) == 1;
}
bool Dh::checkPubKeyEx(const BIGNUM* pub_key) noexcept {
  return DH_check_pub_key_ex(dh_.get(), pub_key) == 1;
}
int Dh::bits() const noexcept {
  return DH_bits(dh_.get());
}
int Dh::size() const noexcept {
  return DH_size(dh_.get());
}
int Dh::securityBits() const noexcept {
  return DH_security_bits(dh_.get());
}
void Dh::get0Pqg(const BIGNUM** p, const BIGNUM** q, const BIGNUM** g)
    const noexcept {
  DH_get0_pqg(dh_.get(), p, q, g);
}
bool Dh::set0Pqg(BIGNUM* p, BIGNUM* q, BIGNUM* g) noexcept {
  return DH_set0_pqg(dh_.get(), p, q, g) == 1;
}
void Dh::get0Key(const BIGNUM** pub_key, const BIGNUM** priv_key)
    const noexcept {
  DH_get0_key(dh_.get(), pub_key, priv_key);
}
bool Dh::set0Key(BIGNUM* pub_key, BIGNUM* priv_key) noexcept {
  return DH_set0_key(dh_.get(), pub_key, priv_key) == 1;
}
const BIGNUM* Dh::get0P() const noexcept {
  return DH_get0_p(dh_.get());
}
const BIGNUM* Dh::get0Q() const noexcept {
  return DH_get0_q(dh_.get());
}
const BIGNUM* Dh::get0G() const noexcept {
  return DH_get0_g(dh_.get());
}
const BIGNUM* Dh::get0PrivKey() const noexcept {
  return DH_get0_priv_key(dh_.get());
}
const BIGNUM* Dh::get0PubKey() const noexcept {
  return DH_get0_pub_key(dh_.get());
}
long Dh::getLength() const noexcept {
  return DH_get_length(dh_.get());
}
bool Dh::setLength(long length) noexcept {
  return DH_set_length(dh_.get(), length) == 1;
}
Dh Dh::dup() const noexcept {
  auto result = DHparams_dup(dh_.get());
  if (!result) {
    return Dh(nullptr);
  }
  return Dh(result);
}

} // namespace meta_crypto::osslpp
