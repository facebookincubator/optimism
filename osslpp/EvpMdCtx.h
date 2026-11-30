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

#include "meta_crypto/osslpp/smartpointers/EvpMdCtx.h"

namespace meta_crypto::osslpp {
class EvpMdCtx {
 public:
  // Ergonomic APIs
  //
  // Prefer to call these APIs when possible.
  EvpMdCtx() noexcept : ctx_(MakeUnique<EVP_MD_CTX>()) {}

  bool digestInitSha1() noexcept;
  bool digestInitSha224() noexcept;
  bool digestInitSha256() noexcept;
  bool digestInitSha384() noexcept;
  bool digestInitSha512() noexcept;
  bool digestInitSha512_256() noexcept;
  bool digestInitSha3_256() noexcept;
  bool digestInit(const EVP_MD* type) noexcept;
  bool digestInitEx(const EVP_MD* type) noexcept;

  bool digestUpdate(std::span<const uint8_t> data) noexcept;
  bool digestUpdate(const void* data, size_t count) noexcept;

  bool digestFinal(std::span<uint8_t> md, uint32_t* size) noexcept;
  bool digestFinal(uint8_t* md, uint32_t* size) noexcept;

  bool digestFinalEx(std::span<uint8_t> md, uint32_t* size) noexcept;
  bool digestFinalEx(uint8_t* md, uint32_t* size) noexcept;

  bool digestFinalXof(std::span<uint8_t> md) noexcept;
  bool digestFinalXof(uint8_t* md, size_t len) noexcept;

  bool reset() noexcept;

  EvpMdCtx copy() const noexcept;

  const EVP_MD* md() const noexcept;

  EVP_PKEY_CTX* pkeyCtx() const noexcept;
  void setPkeyCtx(EVP_PKEY_CTX* pctx) noexcept;

  bool ctrl(int cmd, int p1, void* p2) noexcept;

  void setFlags(int flags) noexcept;
  void clearFlags(int flags) noexcept;
  int testFlags(int flags) const noexcept;

  // Digest Sign/Verify APIs
  bool digestSignInit(
      EVP_PKEY_CTX** pctx,
      const EVP_MD* type,
      EVP_PKEY* pkey) noexcept;

  bool digestSignUpdate(std::span<const uint8_t> data) noexcept;
  bool digestSignUpdate(const void* data, size_t count) noexcept;

  bool digestSignFinal(std::span<uint8_t> sig, size_t* siglen) noexcept;
  bool digestSignFinal(uint8_t* sig, size_t* siglen) noexcept;

  bool digestSign(
      std::span<uint8_t> sig,
      size_t* siglen,
      std::span<const uint8_t> tbs) noexcept;
  bool digestSign(
      uint8_t* sig,
      size_t* siglen,
      const uint8_t* tbs,
      size_t tbslen) noexcept;

  bool digestVerifyInit(
      EVP_PKEY_CTX** pctx,
      const EVP_MD* type,
      EVP_PKEY* pkey) noexcept;

  bool digestVerifyUpdate(std::span<const uint8_t> data) noexcept;
  bool digestVerifyUpdate(const void* data, size_t count) noexcept;

  bool digestVerifyFinal(std::span<const uint8_t> sig) noexcept;
  bool digestVerifyFinal(const uint8_t* sig, size_t siglen) noexcept;

  bool digestVerify(
      std::span<const uint8_t> sig,
      std::span<const uint8_t> tbs) noexcept;
  bool digestVerify(
      const uint8_t* sig,
      size_t siglen,
      const uint8_t* tbs,
      size_t tbslen) noexcept;

  // Legacy Sign/Verify APIs
  bool signInit(const EVP_MD* type) noexcept;
  bool signUpdate(std::span<const uint8_t> data) noexcept;
  bool signUpdate(const void* data, size_t count) noexcept;
  bool
  signFinal(std::span<uint8_t> sig, uint32_t* siglen, EVP_PKEY* pkey) noexcept;
  bool signFinal(uint8_t* sig, uint32_t* siglen, EVP_PKEY* pkey) noexcept;

  bool verifyInit(const EVP_MD* type) noexcept;
  bool verifyUpdate(std::span<const uint8_t> data) noexcept;
  bool verifyUpdate(const void* data, size_t count) noexcept;
  bool verifyFinal(std::span<const uint8_t> sig, EVP_PKEY* pkey) noexcept;
  bool
  verifyFinal(const uint8_t* sig, uint32_t siglen, EVP_PKEY* pkey) noexcept;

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

  EVP_MD_CTX* get() const noexcept {
    return ctx_.get();
  }

  EVP_MD_CTX* get_const_correct() noexcept {
    return ctx_.get();
  }

  const EVP_MD_CTX* get_const_correct() const noexcept {
    return ctx_.get();
  }

  EVP_MD_CTX* release() noexcept {
    return ctx_.release();
  }

  // Operators
  explicit operator bool() const noexcept {
    return ctx_ != nullptr;
  }

  bool operator==(std::nullptr_t) const noexcept {
    return ctx_ == nullptr;
  }

  bool operator!=(std::nullptr_t) const noexcept {
    return ctx_ != nullptr;
  }

  // Compatibility APIs
  //
  // These APIs can be used to convert to/from other openssl smart pointers.
  explicit EvpMdCtx(UniquePtr<EVP_MD_CTX> ctx) noexcept
      : ctx_(std::move(ctx)) {}

  template <class Deleter>
  explicit EvpMdCtx(std::unique_ptr<EVP_MD_CTX, Deleter> ctx) noexcept
      : ctx_(UniquePtr<EVP_MD_CTX>(ctx.release())) {}

  operator UniquePtr<EVP_MD_CTX>() && noexcept {
    return std::move(ctx_);
  }

  template <class Deleter>
  operator std::unique_ptr<EVP_MD_CTX, Deleter>() && noexcept {
    return std::unique_ptr<EVP_MD_CTX, Deleter>(ctx_.release());
  }

  explicit EvpMdCtx(EVP_MD_CTX* evpmdctx) noexcept
      : ctx_(UniquePtr<EVP_MD_CTX>(evpmdctx)) {}

 private:
  UniquePtr<EVP_MD_CTX> ctx_;
};
} // namespace meta_crypto::osslpp
