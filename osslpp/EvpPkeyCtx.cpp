// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "meta_crypto/osslpp/EvpPkeyCtx.h"

#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rsa.h>

namespace meta_crypto::osslpp {

EvpPkeyCtx EvpPkeyCtx::fromId(int id) noexcept {
  return EvpPkeyCtx(EVP_PKEY_CTX_new_id(id, nullptr));
}

EvpPkeyCtx::EvpPkeyCtx(EVP_PKEY* pkey) noexcept
    : ctx_(UniquePtr<EVP_PKEY_CTX>(EVP_PKEY_CTX_new(pkey, nullptr))) {}

bool EvpPkeyCtx::signInit() noexcept {
  return 1 == EVP_PKEY_sign_init(ctx_.get());
}

bool EvpPkeyCtx::sign(
    std::span<uint8_t> sig,
    size_t* siglen,
    std::span<const uint8_t> tbs) noexcept {
  return sign(
      sig.empty() ? nullptr : sig.data(), siglen, tbs.data(), tbs.size());
}

bool EvpPkeyCtx::sign(
    uint8_t* sig,
    size_t* siglen,
    const uint8_t* tbs,
    size_t tbslen) noexcept {
  return 1 == EVP_PKEY_sign(ctx_.get(), sig, siglen, tbs, tbslen);
}

bool EvpPkeyCtx::verifyInit() noexcept {
  return 1 == EVP_PKEY_verify_init(ctx_.get());
}

bool EvpPkeyCtx::verify(
    std::span<const uint8_t> sig,
    std::span<const uint8_t> tbs) noexcept {
  return verify(sig.data(), sig.size(), tbs.data(), tbs.size());
}

bool EvpPkeyCtx::verify(
    const uint8_t* sig,
    size_t siglen,
    const uint8_t* tbs,
    size_t tbslen) noexcept {
  return 1 == EVP_PKEY_verify(ctx_.get(), sig, siglen, tbs, tbslen);
}

bool EvpPkeyCtx::verifyRecoverInit() noexcept {
  return 1 == EVP_PKEY_verify_recover_init(ctx_.get());
}

bool EvpPkeyCtx::verifyRecover(
    std::span<uint8_t> rout,
    size_t* routlen,
    std::span<const uint8_t> sig) noexcept {
  return verifyRecover(
      rout.empty() ? nullptr : rout.data(), routlen, sig.data(), sig.size());
}

bool EvpPkeyCtx::verifyRecover(
    uint8_t* rout,
    size_t* routlen,
    const uint8_t* sig,
    size_t siglen) noexcept {
  return 1 == EVP_PKEY_verify_recover(ctx_.get(), rout, routlen, sig, siglen);
}

bool EvpPkeyCtx::encryptInit() noexcept {
  return 1 == EVP_PKEY_encrypt_init(ctx_.get());
}

bool EvpPkeyCtx::encrypt(
    std::span<uint8_t> out,
    size_t* outlen,
    std::span<const uint8_t> in) noexcept {
  return encrypt(
      out.empty() ? nullptr : out.data(), outlen, in.data(), in.size());
}

bool EvpPkeyCtx::encrypt(
    uint8_t* out,
    size_t* outlen,
    const uint8_t* in,
    size_t inlen) noexcept {
  return 1 == EVP_PKEY_encrypt(ctx_.get(), out, outlen, in, inlen);
}

bool EvpPkeyCtx::decryptInit() noexcept {
  return 1 == EVP_PKEY_decrypt_init(ctx_.get());
}

bool EvpPkeyCtx::decrypt(
    std::span<uint8_t> out,
    size_t* outlen,
    std::span<const uint8_t> in) noexcept {
  return decrypt(
      out.empty() ? nullptr : out.data(), outlen, in.data(), in.size());
}

bool EvpPkeyCtx::decrypt(
    uint8_t* out,
    size_t* outlen,
    const uint8_t* in,
    size_t inlen) noexcept {
  return 1 == EVP_PKEY_decrypt(ctx_.get(), out, outlen, in, inlen);
}

bool EvpPkeyCtx::deriveInit() noexcept {
  return 1 == EVP_PKEY_derive_init(ctx_.get());
}

bool EvpPkeyCtx::deriveSetPeer(EVP_PKEY* peer) noexcept {
  return 1 == EVP_PKEY_derive_set_peer(ctx_.get(), peer);
}

bool EvpPkeyCtx::derive(std::span<uint8_t> key, size_t* keylen) noexcept {
  return derive(key.empty() ? nullptr : key.data(), keylen);
}

bool EvpPkeyCtx::derive(uint8_t* key, size_t* keylen) noexcept {
  return 1 == EVP_PKEY_derive(ctx_.get(), key, keylen);
}

bool EvpPkeyCtx::paramgenInit() noexcept {
  return 1 == EVP_PKEY_paramgen_init(ctx_.get());
}

bool EvpPkeyCtx::paramgen(EVP_PKEY** ppkey) noexcept {
  return 1 == EVP_PKEY_paramgen(ctx_.get(), ppkey);
}

bool EvpPkeyCtx::keygenInit() noexcept {
  return 1 == EVP_PKEY_keygen_init(ctx_.get());
}

bool EvpPkeyCtx::keygen(EVP_PKEY** ppkey) noexcept {
  return 1 == EVP_PKEY_keygen(ctx_.get(), ppkey);
}

bool EvpPkeyCtx::ctrl(
    int keytype,
    int optype,
    int cmd,
    int p1,
    void* p2) noexcept {
  return 1 <= EVP_PKEY_CTX_ctrl(ctx_.get(), keytype, optype, cmd, p1, p2);
}

bool EvpPkeyCtx::ctrlStr(const char* type, const char* value) noexcept {
  return 1 <= EVP_PKEY_CTX_ctrl_str(ctx_.get(), type, value);
}

bool EvpPkeyCtx::ctrlUint64(
    int keytype,
    int optype,
    int cmd,
    uint64_t value) noexcept {
  return 1 <= EVP_PKEY_CTX_ctrl_uint64(ctx_.get(), keytype, optype, cmd, value);
}

bool EvpPkeyCtx::str2ctrl(int cmd, const char* str) noexcept {
  return 1 <= EVP_PKEY_CTX_str2ctrl(ctx_.get(), cmd, str);
}

bool EvpPkeyCtx::hex2ctrl(int cmd, const char* hex) noexcept {
  return 1 <= EVP_PKEY_CTX_hex2ctrl(ctx_.get(), cmd, hex);
}

bool EvpPkeyCtx::md(int optype, int cmd, const char* md) noexcept {
  return 1 <= EVP_PKEY_CTX_md(ctx_.get(), optype, cmd, md);
}

bool EvpPkeyCtx::setRsaPadding(int pad) noexcept {
  return 1 <= EVP_PKEY_CTX_set_rsa_padding(ctx_.get(), pad);
}

bool EvpPkeyCtx::setRsaPssSaltlen(int len) noexcept {
  return 1 <= EVP_PKEY_CTX_set_rsa_pss_saltlen(ctx_.get(), len);
}

bool EvpPkeyCtx::setRsaMgf1Md(const EVP_MD* md) noexcept {
  return 1 <= EVP_PKEY_CTX_set_rsa_mgf1_md(ctx_.get(), md);
}

bool EvpPkeyCtx::setRsaKeygenPubexp(BIGNUM* pubexp) noexcept {
  return 1 <= EVP_PKEY_CTX_set_rsa_keygen_pubexp(ctx_.get(), pubexp);
}

bool EvpPkeyCtx::setSignatureMd(const EVP_MD* md) noexcept {
  return 1 <= EVP_PKEY_CTX_set_signature_md(ctx_.get(), md);
}

bool EvpPkeyCtx::setHkdfMd(const EVP_MD* md) noexcept {
  return 1 <= EVP_PKEY_CTX_set_hkdf_md(ctx_.get(), md);
}

bool EvpPkeyCtx::setHkdfSalt(std::span<const uint8_t> salt) noexcept {
  return setHkdfSalt(salt.data(), static_cast<int>(salt.size()));
}

bool EvpPkeyCtx::setHkdfSalt(const uint8_t* salt, int saltlen) noexcept {
  return 1 <= EVP_PKEY_CTX_set1_hkdf_salt(ctx_.get(), salt, saltlen);
}

bool EvpPkeyCtx::addHkdfInfo(std::span<const uint8_t> info) noexcept {
  return addHkdfInfo(info.data(), static_cast<int>(info.size()));
}

bool EvpPkeyCtx::addHkdfInfo(const uint8_t* info, int infolen) noexcept {
  return 1 <= EVP_PKEY_CTX_add1_hkdf_info(ctx_.get(), info, infolen);
}

bool EvpPkeyCtx::setHkdfKey(std::span<const uint8_t> key) noexcept {
  return setHkdfKey(key.data(), static_cast<int>(key.size()));
}

bool EvpPkeyCtx::setHkdfKey(const uint8_t* key, int keylen) noexcept {
  return 1 <= EVP_PKEY_CTX_set1_hkdf_key(ctx_.get(), key, keylen);
}

bool EvpPkeyCtx::setRsaOaepMd(const EVP_MD* md) noexcept {
  return 1 <= EVP_PKEY_CTX_set_rsa_oaep_md(ctx_.get(), md);
}

bool EvpPkeyCtx::setRsaKeygenBits(int bits) noexcept {
  return 1 <= EVP_PKEY_CTX_set_rsa_keygen_bits(ctx_.get(), bits);
}

bool EvpPkeyCtx::setEcParamgenCurveNid(int nid) noexcept {
  return 1 <= EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx_.get(), nid);
}

int EvpPkeyCtx::getOperation() noexcept {
  return EVP_PKEY_CTX_get_operation(ctx_.get());
}

void EvpPkeyCtx::set0KeygenInfo(int* dat, int datlen) noexcept {
  EVP_PKEY_CTX_set0_keygen_info(ctx_.get(), dat, datlen);
}

void EvpPkeyCtx::setData(void* data) noexcept {
  EVP_PKEY_CTX_set_data(ctx_.get(), data);
}

void* EvpPkeyCtx::getData() noexcept {
  return EVP_PKEY_CTX_get_data(ctx_.get());
}

EVP_PKEY* EvpPkeyCtx::get0Pkey() noexcept {
  return EVP_PKEY_CTX_get0_pkey(ctx_.get());
}

EVP_PKEY* EvpPkeyCtx::get0Peerkey() noexcept {
  return EVP_PKEY_CTX_get0_peerkey(ctx_.get());
}

void EvpPkeyCtx::setAppData(void* data) noexcept {
  EVP_PKEY_CTX_set_app_data(ctx_.get(), data);
}

void* EvpPkeyCtx::getAppData() noexcept {
  return EVP_PKEY_CTX_get_app_data(ctx_.get());
}

int EvpPkeyCtx::getKeygenInfo(int idx) noexcept {
  return EVP_PKEY_CTX_get_keygen_info(ctx_.get(), idx);
}

void EvpPkeyCtx::setCb(EVP_PKEY_gen_cb* cb) noexcept {
  EVP_PKEY_CTX_set_cb(ctx_.get(), cb);
}

EVP_PKEY_gen_cb* EvpPkeyCtx::getCb() noexcept {
  return EVP_PKEY_CTX_get_cb(ctx_.get());
}

EvpPkeyCtx EvpPkeyCtx::dup() const noexcept {
  if (!ctx_.get()) {
    return EvpPkeyCtx(nullptr);
  }
  return EvpPkeyCtx(EVP_PKEY_CTX_dup(ctx_.get()));
}

} // namespace meta_crypto::osslpp
