// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "meta_crypto/osslpp/Rsa.h"

#include <openssl/bn.h>
#include <openssl/rsa.h>

namespace meta_crypto::osslpp {

bool Rsa::generateKey(int bits, uint64_t exponent) noexcept {
  BIGNUM* bn_exponent = BN_new();
  if (!bn_exponent) {
    return false;
  }
  if (!BN_set_word(bn_exponent, exponent)) {
    BN_free(bn_exponent);
    return false;
  }
  int result = RSA_generate_key_ex(rsa_.get(), bits, bn_exponent, nullptr);
  BN_free(bn_exponent);
  return result == 1;
}

int Rsa::publicEncrypt(
    std::span<const uint8_t> from,
    std::span<uint8_t> to,
    int padding) noexcept {
  return publicEncrypt(from.data(), from.size(), to.data(), padding);
}

int Rsa::publicEncrypt(
    const uint8_t* from,
    size_t from_len,
    uint8_t* to,
    int padding) noexcept {
  return RSA_public_encrypt(
      static_cast<int>(from_len), from, to, rsa_.get(), padding);
}

int Rsa::privateDecrypt(
    std::span<const uint8_t> from,
    std::span<uint8_t> to,
    int padding) noexcept {
  return privateDecrypt(from.data(), from.size(), to.data(), padding);
}

int Rsa::privateDecrypt(
    const uint8_t* from,
    size_t from_len,
    uint8_t* to,
    int padding) noexcept {
  return RSA_private_decrypt(
      static_cast<int>(from_len), from, to, rsa_.get(), padding);
}

int Rsa::privateEncrypt(
    std::span<const uint8_t> from,
    std::span<uint8_t> to,
    int padding) noexcept {
  return privateEncrypt(from.data(), from.size(), to.data(), padding);
}

int Rsa::privateEncrypt(
    const uint8_t* from,
    size_t from_len,
    uint8_t* to,
    int padding) noexcept {
  return RSA_private_encrypt(
      static_cast<int>(from_len), from, to, rsa_.get(), padding);
}

int Rsa::publicDecrypt(
    std::span<const uint8_t> from,
    std::span<uint8_t> to,
    int padding) noexcept {
  return publicDecrypt(from.data(), from.size(), to.data(), padding);
}

int Rsa::publicDecrypt(
    const uint8_t* from,
    size_t from_len,
    uint8_t* to,
    int padding) noexcept {
  return RSA_public_decrypt(
      static_cast<int>(from_len), from, to, rsa_.get(), padding);
}

bool Rsa::sign(
    int type,
    std::span<const uint8_t> message,
    std::span<uint8_t> signature,
    uint32_t* signature_len) noexcept {
  return sign(
      type, message.data(), message.size(), signature.data(), signature_len);
}

bool Rsa::sign(
    int type,
    const uint8_t* message,
    size_t message_len,
    uint8_t* signature,
    uint32_t* signature_len) noexcept {
  return RSA_sign(
             type,
             message,
             static_cast<unsigned int>(message_len),
             signature,
             signature_len,
             rsa_.get()) == 1;
}

bool Rsa::verify(
    int type,
    std::span<const uint8_t> message,
    std::span<const uint8_t> signature) noexcept {
  return verify(
      type, message.data(), message.size(), signature.data(), signature.size());
}

bool Rsa::verify(
    int type,
    const uint8_t* message,
    size_t message_len,
    const uint8_t* signature,
    size_t signature_len) noexcept {
  return RSA_verify(
             type,
             message,
             static_cast<unsigned int>(message_len),
             signature,
             static_cast<unsigned int>(signature_len),
             rsa_.get()) == 1;
}

bool Rsa::setKey(BIGNUM* n, BIGNUM* e, BIGNUM* d) noexcept {
  return RSA_set0_key(rsa_.get(), n, e, d) == 1;
}

void Rsa::getKey(const BIGNUM** n, const BIGNUM** e, const BIGNUM** d)
    const noexcept {
  RSA_get0_key(rsa_.get(), n, e, d);
}

int Rsa::size() const noexcept {
  return RSA_size(rsa_.get());
}

int Rsa::bits() const noexcept {
  return RSA_bits(rsa_.get());
}

int Rsa::securityBits() const noexcept {
  return RSA_security_bits(rsa_.get());
}

bool Rsa::checkKey() const noexcept {
  return RSA_check_key(rsa_.get()) == 1;
}

int Rsa::i2dRSAPublicKey(uint8_t** pp) const noexcept {
  return ::i2d_RSAPublicKey(rsa_.get(), pp);
}

Rsa Rsa::d2iRSAPublicKey(const uint8_t** pp, long length) noexcept {
  RSA* rsa = ::d2i_RSAPublicKey(nullptr, pp, length);
  return Rsa(rsa);
}

int Rsa::paddingCheckPKCS1Type2(
    uint8_t* to,
    int tlen,
    const uint8_t* from,
    int flen,
    int rsa_len) noexcept {
  return RSA_padding_check_PKCS1_type_2(to, tlen, from, flen, rsa_len);
}

int Rsa::paddingCheckPKCS1OAEPMgf1(
    uint8_t* to,
    int tlen,
    const uint8_t* from,
    int flen,
    int num,
    const uint8_t* param,
    int plen,
    const EVP_MD* md,
    const EVP_MD* mgf1md) noexcept {
  return RSA_padding_check_PKCS1_OAEP_mgf1(
      to, tlen, from, flen, num, param, plen, md, mgf1md);
}

int Rsa::paddingAddPKCS1PSS(
    uint8_t* EM,
    const uint8_t* mHash,
    const EVP_MD* Hash,
    int sLen) noexcept {
  return RSA_padding_add_PKCS1_PSS(rsa_.get(), EM, mHash, Hash, sLen);
}

int Rsa::verifyPKCS1PSS(
    const uint8_t* mHash,
    const EVP_MD* Hash,
    const uint8_t* EM,
    int sLen) noexcept {
  return RSA_verify_PKCS1_PSS(rsa_.get(), mHash, Hash, EM, sLen);
}

const BIGNUM* Rsa::getE() const noexcept {
  return RSA_get0_e(rsa_.get());
}

const BIGNUM* Rsa::getN() const noexcept {
  return RSA_get0_n(rsa_.get());
}

void Rsa::getFactors(const BIGNUM** p, const BIGNUM** q) const noexcept {
  RSA_get0_factors(rsa_.get(), p, q);
}

void Rsa::getCrtParams(
    const BIGNUM** dmp1,
    const BIGNUM** dmq1,
    const BIGNUM** iqmp) const noexcept {
  RSA_get0_crt_params(rsa_.get(), dmp1, dmq1, iqmp);
}

} // namespace meta_crypto::osslpp
