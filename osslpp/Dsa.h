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

#include "meta_crypto/osslpp/smartpointers/Dsa.h"

namespace meta_crypto::osslpp {
class Dsa {
 public:
  // Ergonomic APIs
  Dsa() noexcept : dsa_(MakeUnique<DSA>()) {}

  bool upRef() noexcept;

  int size() const noexcept;

  int bits() const noexcept;

  int securityBits() const noexcept;

  bool signSetup(BN_CTX* ctx_in, BIGNUM** kinvp, BIGNUM** rp) noexcept;

  bool sign(
      int type,
      std::span<const uint8_t> dgst,
      std::span<uint8_t> sig,
      uint32_t* siglen) noexcept;
  bool sign(
      int type,
      const uint8_t* dgst,
      size_t dgst_len,
      uint8_t* sig,
      uint32_t* siglen) noexcept;

  bool verify(
      int type,
      std::span<const uint8_t> dgst,
      std::span<const uint8_t> sig) noexcept;
  bool verify(
      int type,
      const uint8_t* dgst,
      size_t dgst_len,
      const uint8_t* sig,
      size_t sig_len) noexcept;

  DSA_SIG* doSign(std::span<const uint8_t> dgst) noexcept;
  DSA_SIG* doSign(const uint8_t* dgst, size_t dlen) noexcept;

  bool doVerify(std::span<const uint8_t> dgst, DSA_SIG* sig) noexcept;
  bool doVerify(const uint8_t* dgst, size_t dgst_len, DSA_SIG* sig) noexcept;

  bool generateParametersEx(
      int bits,
      std::span<const uint8_t> seed,
      int* counter_ret,
      unsigned long* h_ret,
      BN_GENCB* cb) noexcept;
  bool generateParametersEx(
      int bits,
      const uint8_t* seed,
      size_t seed_len,
      int* counter_ret,
      unsigned long* h_ret,
      BN_GENCB* cb) noexcept;

  bool generateKey() noexcept;

  bool setMethod(const DSA_METHOD* meth) noexcept;

  const DSA_METHOD* getMethod() const noexcept;

  void getPqg(const BIGNUM** p, const BIGNUM** q, const BIGNUM** g)
      const noexcept;

  bool setPqg(BIGNUM* p, BIGNUM* q, BIGNUM* g) noexcept;

  void getKey(const BIGNUM** pub_key, const BIGNUM** priv_key) const noexcept;

  bool setKey(BIGNUM* pub_key, BIGNUM* priv_key) noexcept;

  const BIGNUM* getP() const noexcept;

  const BIGNUM* getQ() const noexcept;

  const BIGNUM* getG() const noexcept;

  const BIGNUM* getPubKey() const noexcept;

  const BIGNUM* getPrivKey() const noexcept;

  void clearFlags(int flags) noexcept;

  int testFlags(int flags) const noexcept;

  void setFlags(int flags) noexcept;

  ENGINE* getEngine() noexcept;

  bool setExData(int idx, void* arg) noexcept;

  void* getExData(int idx) const noexcept;

  Dsa copy() const noexcept;

  // Migration APIs
  template <typename F, typename... Args>
  auto call(F f, Args... args) noexcept {
    return f(get_const_correct(), args...);
  }

  template <typename F, typename... Args>
  auto call(F f, Args... args) const noexcept {
    return f(get_const_correct(), args...);
  }

  DSA* get() const noexcept {
    return dsa_.get();
  }

  DSA* get_const_correct() noexcept {
    return dsa_.get();
  }

  const DSA* get_const_correct() const noexcept {
    return dsa_.get();
  }

  // Compatibility APIs
  explicit Dsa(UniquePtr<DSA> dsa) noexcept : dsa_(std::move(dsa)) {}

  template <class Deleter>
  explicit Dsa(std::unique_ptr<DSA, Deleter> dsa) noexcept
      : dsa_(UniquePtr<DSA>(dsa.release())) {}

  operator UniquePtr<DSA>() && noexcept {
    return std::move(dsa_);
  }

  template <class Deleter>
  operator std::unique_ptr<DSA, Deleter>() && noexcept {
    return std::unique_ptr<DSA, Deleter>(dsa_.release());
  }

  explicit Dsa(DSA* dsa) noexcept : dsa_(UniquePtr<DSA>(dsa)) {}

 private:
  UniquePtr<DSA> dsa_;
};
} // namespace meta_crypto::osslpp
