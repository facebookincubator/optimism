// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <openssl/dh.h>
#include <openssl/ossl_typ.h>
#include <stddef.h>
#include <stdint.h>
#include <memory>
#include <span>
#include <utility>

#include "meta_crypto/osslpp/smartpointers/Dh.h"

namespace meta_crypto::osslpp {
class Dh {
 public:
  // Ergonomic APIs
  //
  // Prefer to call these APIs when possible.
  Dh() noexcept : dh_(MakeUnique<DH>()) {}

  // Static factory method that duplicates the DH object by incrementing the
  // reference count
  static Dh dup_from(DH* dh) noexcept;

  bool generateParameters(
      int prime_len,
      int generator,
      BN_GENCB* cb = nullptr) noexcept;

  bool generateKey() noexcept;

  bool computeKey(
      std::span<uint8_t> key,
      const BIGNUM* pub_key,
      int32_t* key_size) noexcept;
  bool
  computeKey(uint8_t* key, const BIGNUM* pub_key, int32_t* key_size) noexcept;

  bool computeKeyPadded(
      std::span<uint8_t> key,
      const BIGNUM* pub_key,
      int32_t* key_size) noexcept;
  bool computeKeyPadded(
      uint8_t* key,
      const BIGNUM* pub_key,
      int32_t* key_size) noexcept;

  bool checkParams(int* ret) noexcept;
  bool checkParamsEx() noexcept;

  bool check(int* codes) noexcept;
  bool checkEx() noexcept;

  bool checkPubKey(const BIGNUM* pub_key, int* codes) noexcept;
  bool checkPubKeyEx(const BIGNUM* pub_key) noexcept;

  int bits() const noexcept;
  int size() const noexcept;
  int securityBits() const noexcept;

  void get0Pqg(const BIGNUM** p, const BIGNUM** q, const BIGNUM** g)
      const noexcept;
  bool set0Pqg(BIGNUM* p, BIGNUM* q, BIGNUM* g) noexcept;

  void get0Key(const BIGNUM** pub_key, const BIGNUM** priv_key) const noexcept;
  bool set0Key(BIGNUM* pub_key, BIGNUM* priv_key) noexcept;

  const BIGNUM* get0P() const noexcept;
  const BIGNUM* get0Q() const noexcept;
  const BIGNUM* get0G() const noexcept;
  const BIGNUM* get0PrivKey() const noexcept;
  const BIGNUM* get0PubKey() const noexcept;

  long getLength() const noexcept;
  bool setLength(long length) noexcept;

  Dh dup() const noexcept;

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

  DH* get() const noexcept {
    return dh_.get();
  }

  // Releases ownership of the underlying DH pointer and returns it.
  // After calling release(), the Dh object will be null and the caller
  // is responsible for freeing the returned pointer.
  DH* release() noexcept {
    return dh_.release();
  }

  DH* get_const_correct() noexcept {
    return dh_.get();
  }

  const DH* get_const_correct() const noexcept {
    return dh_.get();
  }

  // Compatibility APIs
  //
  // These APIs can be used to convert to/from other openssl smart pointers.
  explicit Dh(UniquePtr<DH> dh) noexcept : dh_(std::move(dh)) {}

  template <class Deleter>
  explicit Dh(std::unique_ptr<DH, Deleter> dh) noexcept
      : dh_(UniquePtr<DH>(dh.release())) {}

  operator UniquePtr<DH>() && noexcept {
    return std::move(dh_);
  }

  template <class Deleter>
  operator std::unique_ptr<DH, Deleter>() && noexcept {
    return std::unique_ptr<DH, Deleter>(dh_.release());
  }

  explicit Dh(DH* dh) noexcept : dh_(UniquePtr<DH>(dh)) {}

  /* implicit */ Dh(std::nullptr_t) : dh_(nullptr) {}

  bool operator!=(std::nullptr_t) const {
    return dh_ != nullptr;
  }

  bool operator==(std::nullptr_t) const {
    return dh_ == nullptr;
  }

  operator bool() const {
    return dh_ != nullptr;
  }

 private:
  UniquePtr<DH> dh_;
};
} // namespace meta_crypto::osslpp
