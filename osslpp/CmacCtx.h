// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once
#include <openssl/ossl_typ.h>
#include <memory>
#include <span>
#include <utility>

#include "meta_crypto/osslpp/smartpointers/CmacCtx.h"

namespace meta_crypto::osslpp {

class CmacCtx {
 public:
  // Ergonomic APIs
  //
  // Prefer to call these APIs when possible.
  CmacCtx() noexcept : ctx_(::meta_crypto::osslpp::MakeUnique<CMAC_CTX>()) {}

  bool init(std::span<const uint8_t> key, const EVP_CIPHER* type) noexcept;
  bool
  init(const uint8_t* key, size_t key_size, const EVP_CIPHER* type) noexcept;

  bool initAes128Cbc(std::span<const uint8_t> key) noexcept;
  bool initAes128Cbc(const uint8_t* key, size_t key_size) noexcept;

  bool initAes256Cbc(std::span<const uint8_t> key) noexcept;
  bool initAes256Cbc(const uint8_t* key, size_t key_size) noexcept;

  bool update(std::span<const uint8_t> message) noexcept;
  bool update(const uint8_t* message, size_t message_size) noexcept;

  bool final_(std::span<uint8_t> tag, size_t* tag_size_out) noexcept;
  bool final_(uint8_t* tag, size_t* tag_size_out) noexcept;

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

  CMAC_CTX* get() const noexcept {
    return ctx_.get();
  }

  CMAC_CTX* get_const_correct() noexcept {
    return ctx_.get();
  }

  const CMAC_CTX* get_const_correct() const noexcept {
    return ctx_.get();
  }

  // Compatibility APIs
  //
  // These APIs can be used to convert to/from other openssl smart pointers.
  explicit CmacCtx(::meta_crypto::osslpp::UniquePtr<CMAC_CTX> ctx) noexcept
      : ctx_(std::move(ctx)) {}

  template <class Deleter>
  explicit CmacCtx(std::unique_ptr<CMAC_CTX, Deleter> ctx) noexcept
      : ctx_(::meta_crypto::osslpp::UniquePtr<CMAC_CTX>(ctx.release())) {}

  operator ::meta_crypto::osslpp::UniquePtr<CMAC_CTX>() && noexcept {
    return std::move(ctx_);
  }

  template <class Deleter>
  operator std::unique_ptr<CMAC_CTX, Deleter>() && noexcept {
    return std::unique_ptr<CMAC_CTX, Deleter>(ctx_.release());
  }

  explicit CmacCtx(CMAC_CTX* cmacctx) noexcept
      : ctx_(::meta_crypto::osslpp::UniquePtr<CMAC_CTX>(cmacctx)) {}

 private:
  ::meta_crypto::osslpp::UniquePtr<CMAC_CTX> ctx_;
};

} // namespace meta_crypto::osslpp
