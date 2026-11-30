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

#include "meta_crypto/osslpp/smartpointers/EvpCipherCtx.h"

namespace meta_crypto::osslpp {
class EvpCipherCtx {
 public:
  // Ergonomic APIs
  //
  // Prefer to call these APIs when possible.
  EvpCipherCtx() noexcept : ctx_(MakeUnique<EVP_CIPHER_CTX>()) {}
  static constexpr size_t kAes128BlockSize = 16;
  static constexpr size_t kAes256BlockSize = 16;

  bool encryptInitAes128Cbc() noexcept;
  bool encryptInitAes128Cbc(
      std::span<const uint8_t> key,
      std::span<const uint8_t> nonce) noexcept;
  bool encryptInitAes128Cbc(
      const uint8_t* key,
      size_t key_size,
      const uint8_t* nonce,
      size_t nonce_size) noexcept;
  bool encryptInitAes256Cbc() noexcept;
  bool encryptInitAes256Cbc(
      std::span<const uint8_t> key,
      std::span<const uint8_t> nonce) noexcept;
  bool encryptInitAes256Cbc(
      const uint8_t* key,
      size_t key_size,
      const uint8_t* nonce,
      size_t nonce_size) noexcept;
  bool encryptInit(
      const EVP_CIPHER* type,
      std::span<const uint8_t> key,
      std::span<const uint8_t> nonce) noexcept;
  bool encryptInit(
      const EVP_CIPHER* type,
      const uint8_t* key,
      size_t key_size,
      const uint8_t* nonce,
      size_t nonce_size) noexcept;

  bool decryptInit(
      const EVP_CIPHER* type,
      std::span<const uint8_t> key,
      std::span<const uint8_t> nonce) noexcept;
  bool decryptInit(
      const EVP_CIPHER* type,
      const uint8_t* key,
      size_t key_size,
      const uint8_t* nonce,
      size_t nonce_size) noexcept;
  bool decryptInitAes128Cbc() noexcept;
  bool decryptInitAes128Cbc(
      std::span<const uint8_t> key,
      std::span<const uint8_t> nonce) noexcept;
  bool decryptInitAes128Cbc(
      const uint8_t* key,
      size_t key_size,
      const uint8_t* nonce,
      size_t nonce_size) noexcept;
  bool decryptInitAes256Cbc() noexcept;
  bool decryptInitAes256Cbc(
      std::span<const uint8_t> key,
      std::span<const uint8_t> nonce) noexcept;
  bool decryptInitAes256Cbc(
      const uint8_t* key,
      size_t key_size,
      const uint8_t* nonce,
      size_t nonce_size) noexcept;

  bool encryptInitAes128Ctr() noexcept;
  bool encryptInitAes128Ctr(
      std::span<const uint8_t> key,
      std::span<const uint8_t> nonce) noexcept;
  bool encryptInitAes128Ctr(
      const uint8_t* key,
      size_t key_size,
      const uint8_t* nonce,
      size_t nonce_size) noexcept;
  bool decryptInitAes128Ctr() noexcept;
  bool decryptInitAes128Ctr(
      std::span<const uint8_t> key,
      std::span<const uint8_t> nonce) noexcept;
  bool decryptInitAes128Ctr(
      const uint8_t* key,
      size_t key_size,
      const uint8_t* nonce,
      size_t nonce_size) noexcept;

  bool encryptInitAes256Ctr() noexcept;
  bool encryptInitAes256Ctr(
      std::span<const uint8_t> key,
      std::span<const uint8_t> nonce) noexcept;
  bool encryptInitAes256Ctr(
      const uint8_t* key,
      size_t key_size,
      const uint8_t* nonce,
      size_t nonce_size) noexcept;
  bool decryptInitAes256Ctr() noexcept;
  bool decryptInitAes256Ctr(
      std::span<const uint8_t> key,
      std::span<const uint8_t> nonce) noexcept;
  bool decryptInitAes256Ctr(
      const uint8_t* key,
      size_t key_size,
      const uint8_t* nonce,
      size_t nonce_size) noexcept;

  bool encryptInitAes128Gcm() noexcept;
  bool encryptInitAes128Gcm(
      std::span<const uint8_t> key,
      std::span<const uint8_t> nonce) noexcept;
  bool encryptInitAes128Gcm(
      const uint8_t* key,
      size_t key_size,
      const uint8_t* nonce,
      size_t nonce_size) noexcept;
  bool decryptInitAes128Gcm() noexcept;
  bool decryptInitAes128Gcm(
      std::span<const uint8_t> key,
      std::span<const uint8_t> nonce) noexcept;
  bool decryptInitAes128Gcm(
      const uint8_t* key,
      size_t key_size,
      const uint8_t* nonce,
      size_t nonce_size) noexcept;

  bool encryptInitAes256Gcm() noexcept;
  bool encryptInitAes256Gcm(
      std::span<const uint8_t> key,
      std::span<const uint8_t> nonce) noexcept;
  bool encryptInitAes256Gcm(
      const uint8_t* key,
      size_t key_size,
      const uint8_t* nonce,
      size_t nonce_size) noexcept;
  bool decryptInitAes256Gcm() noexcept;
  bool decryptInitAes256Gcm(
      std::span<const uint8_t> key,
      std::span<const uint8_t> nonce) noexcept;
  bool decryptInitAes256Gcm(
      const uint8_t* key,
      size_t key_size,
      const uint8_t* nonce,
      size_t nonce_size) noexcept;

  bool encryptInitType(const EVP_CIPHER* type) noexcept;

  bool decryptInitType(const EVP_CIPHER* type) noexcept;

  bool encryptInitKey(std::span<const uint8_t> key) noexcept;
  bool encryptInitKey(const uint8_t* key, size_t key_size) noexcept;

  bool decryptInitKey(std::span<const uint8_t> key) noexcept;
  bool decryptInitKey(const uint8_t* key, size_t key_size) noexcept;

  bool encryptInitNonce(std::span<const uint8_t> nonce) noexcept;
  bool encryptInitNonce(const uint8_t* nonce, size_t nonce_size) noexcept;

  bool decryptInitNonce(std::span<const uint8_t> nonce) noexcept;
  bool decryptInitNonce(const uint8_t* nonce, size_t nonce_size) noexcept;
  bool setNonceLength(size_t nonce_size) noexcept;

  bool updateAad(std::span<const uint8_t> input) noexcept;
  bool updateAad(const uint8_t* input, size_t input_size) noexcept;

  bool update(
      std::span<const uint8_t> input,
      std::span<uint8_t> output,
      int32_t* output_size) noexcept;
  bool update(
      const uint8_t* input,
      size_t input_size,
      uint8_t* output,
      int32_t* output_size) noexcept;

  bool doFinal(std::span<uint8_t> output, int32_t* output_size) noexcept;
  bool doFinal(uint8_t* output, int32_t* output_size) noexcept;

  bool doFinal() noexcept;

  bool getTag(std::span<uint8_t> tag) noexcept;
  bool getTag(uint8_t* tag, size_t tag_size) noexcept;

  bool setTag(std::span<const uint8_t> tag) noexcept;
  bool setTag(const uint8_t* tag, size_t tag_size) noexcept;

  size_t blockSize() const noexcept;

  void setPadding(bool enablePadding) noexcept;

  void setWrapAllow(bool allow) noexcept;

  std::unique_ptr<EvpCipherCtx> copy() const noexcept;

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

  EVP_CIPHER_CTX* get() const noexcept {
    return ctx_.get();
  }

  EVP_CIPHER_CTX* get_const_correct() noexcept {
    return ctx_.get();
  }

  const EVP_CIPHER_CTX* get_const_correct() const noexcept {
    return ctx_.get();
  }

  // Compatibility APIs
  //
  // These APIs can be used to convert to/from other openssl smart pointers.
  explicit EvpCipherCtx(UniquePtr<EVP_CIPHER_CTX> ctx) noexcept
      : ctx_(std::move(ctx)) {}

  template <class Deleter>
  explicit EvpCipherCtx(std::unique_ptr<EVP_CIPHER_CTX, Deleter> ctx) noexcept
      : ctx_(UniquePtr<EVP_CIPHER_CTX>(ctx.release())) {}

  operator UniquePtr<EVP_CIPHER_CTX>() && noexcept {
    return std::move(ctx_);
  }

  template <class Deleter>
  operator std::unique_ptr<EVP_CIPHER_CTX, Deleter>() && noexcept {
    return std::unique_ptr<EVP_CIPHER_CTX, Deleter>(ctx_.release());
  }

  static std::unique_ptr<EvpCipherCtx> make() noexcept;

  static std::unique_ptr<EvpCipherCtx> wrap(EVP_CIPHER_CTX* ctx) noexcept;

 private:
  UniquePtr<EVP_CIPHER_CTX> ctx_;
};
} // namespace meta_crypto::osslpp
