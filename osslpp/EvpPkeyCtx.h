// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <openssl/ossl_typ.h>
#include <stddef.h>
#include <stdint.h>
#include <memory>
#include <span>
#include <utility>

#include "meta_crypto/osslpp/smartpointers/EvpPkeyCtx.h"

namespace meta_crypto::osslpp {
class EvpPkeyCtx {
 public:
  // Ergonomic APIs
  //
  // Prefer to call these APIs when possible.
  EvpPkeyCtx() noexcept : ctx_(nullptr) {}

  // Static factory method to create a context from a key type ID
  static EvpPkeyCtx fromId(int id) noexcept;

  // Constructor to create a context from an existing EVP_PKEY
  explicit EvpPkeyCtx(EVP_PKEY* pkey) noexcept;

  // Sign/Verify operations
  bool signInit() noexcept;
  bool sign(
      std::span<uint8_t> sig,
      size_t* siglen,
      std::span<const uint8_t> tbs) noexcept;
  bool sign(
      uint8_t* sig,
      size_t* siglen,
      const uint8_t* tbs,
      size_t tbslen) noexcept;

  bool verifyInit() noexcept;
  bool verify(
      std::span<const uint8_t> sig,
      std::span<const uint8_t> tbs) noexcept;
  bool verify(
      const uint8_t* sig,
      size_t siglen,
      const uint8_t* tbs,
      size_t tbslen) noexcept;

  bool verifyRecoverInit() noexcept;
  bool verifyRecover(
      std::span<uint8_t> rout,
      size_t* routlen,
      std::span<const uint8_t> sig) noexcept;
  bool verifyRecover(
      uint8_t* rout,
      size_t* routlen,
      const uint8_t* sig,
      size_t siglen) noexcept;

  // Encrypt/Decrypt operations
  bool encryptInit() noexcept;
  bool encrypt(
      std::span<uint8_t> out,
      size_t* outlen,
      std::span<const uint8_t> in) noexcept;
  bool encrypt(
      uint8_t* out,
      size_t* outlen,
      const uint8_t* in,
      size_t inlen) noexcept;

  bool decryptInit() noexcept;
  bool decrypt(
      std::span<uint8_t> out,
      size_t* outlen,
      std::span<const uint8_t> in) noexcept;
  bool decrypt(
      uint8_t* out,
      size_t* outlen,
      const uint8_t* in,
      size_t inlen) noexcept;

  // Key derivation operations
  bool deriveInit() noexcept;
  bool deriveSetPeer(EVP_PKEY* peer) noexcept;
  bool derive(std::span<uint8_t> key, size_t* keylen) noexcept;
  bool derive(uint8_t* key, size_t* keylen) noexcept;

  // Key/Parameter generation
  bool paramgenInit() noexcept;
  bool paramgen(EVP_PKEY** ppkey) noexcept;

  bool keygenInit() noexcept;
  bool keygen(EVP_PKEY** ppkey) noexcept;

  // Control operations
  bool ctrl(int keytype, int optype, int cmd, int p1, void* p2) noexcept;
  bool ctrlStr(const char* type, const char* value) noexcept;
  bool ctrlUint64(int keytype, int optype, int cmd, uint64_t value) noexcept;
  bool str2ctrl(int cmd, const char* str) noexcept;
  bool hex2ctrl(int cmd, const char* hex) noexcept;
  bool md(int optype, int cmd, const char* md) noexcept;

  // RSA padding control
  bool setRsaPadding(int pad) noexcept;

  // RSA PSS salt length control
  bool setRsaPssSaltlen(int len) noexcept;

  // RSA MGF1 message digest control
  bool setRsaMgf1Md(const EVP_MD* md) noexcept;

  // RSA keygen public exponent control
  bool setRsaKeygenPubexp(BIGNUM* pubexp) noexcept;

  // Signature message digest control
  bool setSignatureMd(const EVP_MD* md) noexcept;

  // HKDF controls
  bool setHkdfMd(const EVP_MD* md) noexcept;
  bool setHkdfSalt(std::span<const uint8_t> salt) noexcept;
  bool setHkdfSalt(const uint8_t* salt, int saltlen) noexcept;
  bool addHkdfInfo(std::span<const uint8_t> info) noexcept;
  bool addHkdfInfo(const uint8_t* info, int infolen) noexcept;
  bool setHkdfKey(std::span<const uint8_t> key) noexcept;
  bool setHkdfKey(const uint8_t* key, int keylen) noexcept;

  // RSA OAEP message digest control
  bool setRsaOaepMd(const EVP_MD* md) noexcept;

  // RSA keygen bits control
  bool setRsaKeygenBits(int bits) noexcept;

  // EC paramgen curve NID control
  bool setEcParamgenCurveNid(int nid) noexcept;

  // Context operations
  int getOperation() noexcept;
  void set0KeygenInfo(int* dat, int datlen) noexcept;
  void setData(void* data) noexcept;
  void* getData() noexcept;
  EVP_PKEY* get0Pkey() noexcept;
  EVP_PKEY* get0Peerkey() noexcept;
  void setAppData(void* data) noexcept;
  void* getAppData() noexcept;
  int getKeygenInfo(int idx) noexcept;
  void setCb(EVP_PKEY_gen_cb* cb) noexcept;
  EVP_PKEY_gen_cb* getCb() noexcept;

  EvpPkeyCtx dup() const noexcept;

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

  EVP_PKEY_CTX* get() const noexcept {
    return ctx_.get();
  }

  // Releases ownership of the underlying EVP_PKEY_CTX pointer and returns it.
  // After calling release(), the EvpPkeyCtx object will be null and the caller
  // is responsible for freeing the returned pointer.
  EVP_PKEY_CTX* release() noexcept {
    return ctx_.release();
  }

  EVP_PKEY_CTX* get_const_correct() noexcept {
    return ctx_.get();
  }

  const EVP_PKEY_CTX* get_const_correct() const noexcept {
    return ctx_.get();
  }

  // Compatibility APIs
  //
  // These APIs can be used to convert to/from other openssl smart pointers.
  explicit EvpPkeyCtx(UniquePtr<EVP_PKEY_CTX> ctx) noexcept
      : ctx_(std::move(ctx)) {}

  template <class Deleter>
  explicit EvpPkeyCtx(std::unique_ptr<EVP_PKEY_CTX, Deleter> ctx) noexcept
      : ctx_(UniquePtr<EVP_PKEY_CTX>(ctx.release())) {}

  operator UniquePtr<EVP_PKEY_CTX>() && noexcept {
    return std::move(ctx_);
  }

  template <class Deleter>
  operator std::unique_ptr<EVP_PKEY_CTX, Deleter>() && noexcept {
    return std::unique_ptr<EVP_PKEY_CTX, Deleter>(ctx_.release());
  }

  explicit EvpPkeyCtx(EVP_PKEY_CTX* evppkeyctx) noexcept
      : ctx_(UniquePtr<EVP_PKEY_CTX>(evppkeyctx)) {}

  /* implicit */ EvpPkeyCtx(std::nullptr_t) : ctx_(nullptr) {}

  bool operator!=(std::nullptr_t) const {
    return ctx_ != nullptr;
  }

  bool operator==(std::nullptr_t) const {
    return ctx_ == nullptr;
  }

  operator bool() const {
    return ctx_ != nullptr;
  }

 private:
  UniquePtr<EVP_PKEY_CTX> ctx_;
};
} // namespace meta_crypto::osslpp
