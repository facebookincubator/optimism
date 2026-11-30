// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <openssl/ossl_typ.h>
#include <openssl/rsa.h>
#include <stddef.h>
#include <stdint.h>
#include <memory>
#include <span>
#include <utility>

#include "meta_crypto/osslpp/smartpointers/Rsa.h"

namespace meta_crypto::osslpp {
class Rsa {
 public:
  // Ergonomic APIs
  //
  // Prefer to call these APIs when possible.
  Rsa() noexcept : rsa_(MakeUnique<RSA>()) {}

  // Key generation
  bool generateKey(int bits, uint64_t exponent) noexcept;

  // Encryption/Decryption
  int publicEncrypt(
      std::span<const uint8_t> from,
      std::span<uint8_t> to,
      int padding) noexcept;
  int publicEncrypt(
      const uint8_t* from,
      size_t from_len,
      uint8_t* to,
      int padding) noexcept;

  int privateDecrypt(
      std::span<const uint8_t> from,
      std::span<uint8_t> to,
      int padding) noexcept;
  int privateDecrypt(
      const uint8_t* from,
      size_t from_len,
      uint8_t* to,
      int padding) noexcept;

  int privateEncrypt(
      std::span<const uint8_t> from,
      std::span<uint8_t> to,
      int padding) noexcept;
  int privateEncrypt(
      const uint8_t* from,
      size_t from_len,
      uint8_t* to,
      int padding) noexcept;

  int publicDecrypt(
      std::span<const uint8_t> from,
      std::span<uint8_t> to,
      int padding) noexcept;
  int publicDecrypt(
      const uint8_t* from,
      size_t from_len,
      uint8_t* to,
      int padding) noexcept;

  // Sign/Verify
  bool sign(
      int type,
      std::span<const uint8_t> message,
      std::span<uint8_t> signature,
      uint32_t* signature_len) noexcept;
  bool sign(
      int type,
      const uint8_t* message,
      size_t message_len,
      uint8_t* signature,
      uint32_t* signature_len) noexcept;

  bool verify(
      int type,
      std::span<const uint8_t> message,
      std::span<const uint8_t> signature) noexcept;
  bool verify(
      int type,
      const uint8_t* message,
      size_t message_len,
      const uint8_t* signature,
      size_t signature_len) noexcept;

  // Key management
  bool setKey(BIGNUM* n, BIGNUM* e, BIGNUM* d) noexcept;
  void getKey(const BIGNUM** n, const BIGNUM** e, const BIGNUM** d)
      const noexcept;

  // Properties
  int size() const noexcept;
  int bits() const noexcept;
  int securityBits() const noexcept;

  // Check key validity
  bool checkKey() const noexcept;

  // Serialization
  int i2dRSAPublicKey(uint8_t** pp) const noexcept;

  // Static deserialization factory
  static Rsa d2iRSAPublicKey(const uint8_t** pp, long length) noexcept;

  // Padding operations
  int paddingCheckPKCS1Type2(
      uint8_t* to,
      int tlen,
      const uint8_t* from,
      int flen,
      int rsa_len) noexcept;

  int paddingCheckPKCS1OAEPMgf1(
      uint8_t* to,
      int tlen,
      const uint8_t* from,
      int flen,
      int num,
      const uint8_t* param,
      int plen,
      const EVP_MD* md,
      const EVP_MD* mgf1md) noexcept;

  int paddingAddPKCS1PSS(
      uint8_t* EM,
      const uint8_t* mHash,
      const EVP_MD* Hash,
      int sLen) noexcept;

  int verifyPKCS1PSS(
      const uint8_t* mHash,
      const EVP_MD* Hash,
      const uint8_t* EM,
      int sLen) noexcept;

  // Key component accessors
  const BIGNUM* getE() const noexcept;
  const BIGNUM* getN() const noexcept;

  // Factor accessors
  void getFactors(const BIGNUM** p, const BIGNUM** q) const noexcept;

  // CRT parameter accessors
  void getCrtParams(
      const BIGNUM** dmp1,
      const BIGNUM** dmq1,
      const BIGNUM** iqmp) const noexcept;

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

  RSA* get() const noexcept {
    return rsa_.get();
  }

  RSA* get_const_correct() noexcept {
    return rsa_.get();
  }

  const RSA* get_const_correct() const noexcept {
    return rsa_.get();
  }

  // Compatibility APIs
  //
  // These APIs can be used to convert to/from other openssl smart pointers.
  explicit Rsa(UniquePtr<RSA> rsa) noexcept : rsa_(std::move(rsa)) {}

  template <class Deleter>
  /* implicit */ Rsa(std::unique_ptr<RSA, Deleter> rsa) noexcept
      : rsa_(UniquePtr<RSA>(rsa.release())) {}

  operator UniquePtr<RSA>() && noexcept {
    return std::move(rsa_);
  }

  template <class Deleter>
  operator std::unique_ptr<RSA, Deleter>() && noexcept {
    return std::unique_ptr<RSA, Deleter>(rsa_.release());
  }

  /* implicit */ Rsa(std::nullptr_t) : rsa_(nullptr) {}

  bool operator!=(std::nullptr_t) const {
    return rsa_ != nullptr;
  }

  bool operator==(std::nullptr_t) const {
    return rsa_ == nullptr;
  }

  operator bool() const {
    return rsa_ != nullptr;
  }

  // Takes ownership
  explicit Rsa(RSA* rsa) noexcept : rsa_(UniquePtr<RSA>(rsa)) {}

  void swap(Rsa& rsa) noexcept {
    rsa_.swap(rsa.rsa_);
  }

  RSA* release() noexcept {
    return rsa_.release();
  }

 private:
  UniquePtr<RSA> rsa_;
};
} // namespace meta_crypto::osslpp
