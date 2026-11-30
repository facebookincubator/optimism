// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <openssl/bn.h>
#include <openssl/ossl_typ.h>
#include <memory>
#include <utility>
#include "meta_crypto/util/Port.h"

#include "meta_crypto/osslpp/smartpointers/BnCtx.h"

namespace meta_crypto::osslpp {
class BnCtx {
 public:
  // Ergonomic APIs
  //
  // Prefer to call these APIs when possible.
  BnCtx() noexcept : ctx_(MakeUnique<BN_CTX>()) {}

  // Secure allocation
  static BnCtx secureNew() noexcept;

  // Frame operations for temporary BIGNUMs
  void start() noexcept;
  BIGNUM* getBignum() noexcept;
  void end() noexcept;

  // RAII helper for start/end
  class Frame {
   public:
    explicit Frame(BnCtx& ctx) noexcept : ctx_(ctx) {
      ctx_.start();
    }
    ~Frame() noexcept {
      ctx_.end();
    }
    BIGNUM* getBignum() noexcept {
      return ctx_.getBignum();
    }
    Frame(const Frame&) = delete;
    Frame& operator=(const Frame&) = delete;
    Frame(Frame&&) = delete;
    Frame& operator=(Frame&&) = delete;

   private:
    BnCtx& ctx_;
  };

  Frame frame() noexcept {
    return Frame(*this);
  }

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

  BN_CTX* get() const noexcept {
    return ctx_.get();
  }

  BN_CTX* get_const_correct() noexcept {
    return ctx_.get();
  }

  const BN_CTX* get_const_correct() const noexcept {
    return ctx_.get();
  }

  // Compatibility APIs
  //
  // These APIs can be used to convert to/from other openssl smart pointers.
  explicit BnCtx(UniquePtr<BN_CTX> ctx) noexcept : ctx_(std::move(ctx)) {}

  template <class Deleter>
  /* implicit */ BnCtx(std::unique_ptr<BN_CTX, Deleter> ctx) noexcept
      : ctx_(UniquePtr<BN_CTX>(ctx.release())) {}

  operator UniquePtr<BN_CTX>() && noexcept {
    return std::move(ctx_);
  }

  template <class Deleter>
  operator std::unique_ptr<BN_CTX, Deleter>() && noexcept {
    return std::unique_ptr<BN_CTX, Deleter>(ctx_.release());
  }

  /* implicit */ BnCtx(std::nullptr_t) : ctx_(nullptr) {}

  bool operator!=(std::nullptr_t) const {
    return ctx_ != nullptr;
  }

  bool operator==(std::nullptr_t) const {
    return ctx_ == nullptr;
  }

  operator bool() const {
    return ctx_ != nullptr;
  }

  // Takes ownership
  explicit BnCtx(BN_CTX* ctx) noexcept : ctx_(UniquePtr<BN_CTX>(ctx)) {}

  void swap(BnCtx& ctx) noexcept {
    ctx_.swap(ctx.ctx_);
  }

  BN_CTX* release() noexcept {
    return ctx_.release();
  }

 private:
  UniquePtr<BN_CTX> ctx_;
};
} // namespace meta_crypto::osslpp
