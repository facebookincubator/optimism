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

#include "meta_crypto/osslpp/smartpointers/HmacCtx.h"

namespace meta_crypto::osslpp {
class HmacCtx {
 public:
  // Ergonomic APIs
  //
  // Prefer to call these APIs when possible.
  HmacCtx() noexcept : ctx_(MakeUnique<HMAC_CTX>()) {}

  bool init(const EVP_MD* md, std::span<const uint8_t> key) noexcept;
  bool init(const EVP_MD* md, const uint8_t* key, size_t key_size) noexcept;

  bool
  initEx(const EVP_MD* md, std::span<const uint8_t> key, ENGINE* impl) noexcept;
  bool initEx(
      const EVP_MD* md,
      const uint8_t* key,
      size_t key_size,
      ENGINE* impl) noexcept;

  bool update(std::span<const uint8_t> data) noexcept;
  bool update(const uint8_t* data, size_t data_size) noexcept;

  bool final(std::span<uint8_t> md, uint32_t* md_size) noexcept;
  bool final(uint8_t* md, uint32_t* md_size) noexcept;

  bool reset() noexcept;

  size_t size() const noexcept;

  const EVP_MD* getMd() const noexcept;

  void setFlags(unsigned long flags) noexcept;

  HmacCtx copy() const noexcept;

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

  HMAC_CTX* get() const noexcept {
    return ctx_.get();
  }

  HMAC_CTX* get_const_correct() noexcept {
    return ctx_.get();
  }

  const HMAC_CTX* get_const_correct() const noexcept {
    return ctx_.get();
  }

  // Compatibility APIs
  //
  // These APIs can be used to convert to/from other openssl smart pointers.
  explicit HmacCtx(UniquePtr<HMAC_CTX> ctx) noexcept : ctx_(std::move(ctx)) {}

  template <class Deleter>
  explicit HmacCtx(std::unique_ptr<HMAC_CTX, Deleter> ctx) noexcept
      : ctx_(UniquePtr<HMAC_CTX>(ctx.release())) {}

  operator UniquePtr<HMAC_CTX>() && noexcept {
    return std::move(ctx_);
  }

  template <class Deleter>
  operator std::unique_ptr<HMAC_CTX, Deleter>() && noexcept {
    return std::unique_ptr<HMAC_CTX, Deleter>(ctx_.release());
  }

  explicit HmacCtx(HMAC_CTX* hmacctx) noexcept
      : ctx_(UniquePtr<HMAC_CTX>(hmacctx)) {}

 private:
  UniquePtr<HMAC_CTX> ctx_;
};
} // namespace meta_crypto::osslpp
