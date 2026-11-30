// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/ossl_typ.h>
#include <stddef.h>
#include <stdint.h>
#include <memory>
#include <span>
#include <utility>

#include "meta_crypto/osslpp/smartpointers/EcKey.h"

namespace meta_crypto::osslpp {
class EcKey {
 public:
  // Ergonomic APIs
  EcKey() noexcept : ecKey_(MakeUnique<EC_KEY>()) {}

  // Factory for creating key by curve name
  static EcKey newByCurveName(int nid) noexcept;

  // Key generation
  bool generateKey() noexcept;

  // Key validation
  bool checkKey() const noexcept;
  bool canSign() const noexcept;

  // Reference counting
  bool upRef() noexcept;

  // Group operations
  const EC_GROUP* getGroup() const noexcept;
  bool setGroup(const EC_GROUP* group) noexcept;

  // Private key operations
  const BIGNUM* getPrivateKey() const noexcept;
  bool setPrivateKey(const BIGNUM* prv) noexcept;

  // Public key operations
  const EC_POINT* getPublicKey() const noexcept;
  bool setPublicKey(const EC_POINT* pub) noexcept;
  bool setPublicKeyAffineCoordinates(BIGNUM* x, BIGNUM* y) noexcept;

  // Flag operations
  int getFlags() const noexcept;
  void setFlags(int flags) noexcept;
  void clearFlags(int flags) noexcept;

  // Encoding flags
  unsigned int getEncFlags() const noexcept;
  void setEncFlags(unsigned int flags) noexcept;

  // Conversion form
  point_conversion_form_t getConvForm() const noexcept;
  void setConvForm(point_conversion_form_t cform) noexcept;

  // ASN.1 flag
  void setAsn1Flag(int asn1_flag) noexcept;

  // Ex data
  bool setExData(int idx, void* arg) noexcept;
  void* getExData(int idx) const noexcept;

  // Precomputation
  bool precomputeMult(BN_CTX* ctx) noexcept;

  // Engine
  ENGINE* getEngine() const noexcept;

  // Method operations
  const EC_KEY_METHOD* getMethod() const noexcept;
  bool setMethod(const EC_KEY_METHOD* meth) noexcept;

  // Explicit parameters
  int decodedFromExplicitParams() const noexcept;

  // Serialization
  size_t key2buf(point_conversion_form_t form, uint8_t** pbuf, BN_CTX* ctx)
      const noexcept;

  bool oct2key(std::span<const uint8_t> buf, BN_CTX* ctx) noexcept;
  bool oct2key(const uint8_t* buf, size_t len, BN_CTX* ctx) noexcept;

  bool oct2priv(std::span<const uint8_t> buf) noexcept;
  bool oct2priv(const uint8_t* buf, size_t len) noexcept;

  size_t priv2oct(std::span<uint8_t> buf) const noexcept;
  size_t priv2oct(uint8_t* buf, size_t len) const noexcept;

  size_t priv2buf(uint8_t** pbuf) const noexcept;

  // DER serialization for private key
  int i2dECPrivateKey(uint8_t** out) noexcept;
  static EcKey d2iECPrivateKey(const uint8_t** in, long len) noexcept;

  // DER serialization for parameters
  int i2dECParameters(uint8_t** out) noexcept;
  static EcKey d2iECParameters(const uint8_t** in, long len) noexcept;

  // Octet serialization for public key
  int i2oECPublicKey(uint8_t** out) const noexcept;
  static EcKey o2iECPublicKey(const uint8_t** in, long len) noexcept;

  // ECDSA operations
  int ecdsaSign(
      int type,
      std::span<const uint8_t> dgst,
      std::span<uint8_t> sig,
      uint32_t* siglen) noexcept;
  int ecdsaSign(
      int type,
      const uint8_t* dgst,
      int dgstlen,
      uint8_t* sig,
      uint32_t* siglen) noexcept;

  int ecdsaVerify(
      int type,
      std::span<const uint8_t> dgst,
      std::span<const uint8_t> sig) noexcept;
  int ecdsaVerify(
      int type,
      const uint8_t* dgst,
      int dgstlen,
      const uint8_t* sig,
      int siglen) noexcept;

  ECDSA_SIG* ecdsaDoSign(std::span<const uint8_t> dgst) noexcept;
  ECDSA_SIG* ecdsaDoSign(const uint8_t* dgst, int dgst_len) noexcept;

  bool ecdsaDoVerify(
      std::span<const uint8_t> dgst,
      const ECDSA_SIG* sig) noexcept;
  bool ecdsaDoVerify(
      const uint8_t* dgst,
      int dgst_len,
      const ECDSA_SIG* sig) noexcept;

  int ecdsaSize() const noexcept;

  bool ecdsaSignSetup(BN_CTX* ctx, BIGNUM** kinv, BIGNUM** rp) noexcept;

  // ECDH operations
  int ecdhComputeKey(
      void* out,
      size_t outlen,
      const EC_POINT* pub_key,
      void* (*KDF)(const void*, size_t, void*, size_t*)) noexcept;

  // Copy operations
  EcKey dup() const noexcept;
  bool copy(const EcKey& src) noexcept;

  // Migration APIs
  template <typename F, typename... Args>
  auto call(F f, Args... args) noexcept {
    return f(get_const_correct(), args...);
  }

  template <typename F, typename... Args>
  auto call(F f, Args... args) const noexcept {
    return f(get_const_correct(), args...);
  }

  EC_KEY* get() const noexcept {
    return ecKey_.get();
  }

  EC_KEY* get_const_correct() noexcept {
    return ecKey_.get();
  }

  const EC_KEY* get_const_correct() const noexcept {
    return ecKey_.get();
  }

  // Compatibility APIs
  explicit EcKey(UniquePtr<EC_KEY> ecKey) noexcept : ecKey_(std::move(ecKey)) {}

  template <class Deleter>
  explicit EcKey(std::unique_ptr<EC_KEY, Deleter> ecKey) noexcept
      : ecKey_(UniquePtr<EC_KEY>(ecKey.release())) {}

  operator UniquePtr<EC_KEY>() && noexcept {
    return std::move(ecKey_);
  }

  template <class Deleter>
  operator std::unique_ptr<EC_KEY, Deleter>() && noexcept {
    return std::unique_ptr<EC_KEY, Deleter>(ecKey_.release());
  }

  /* implicit */ EcKey(std::nullptr_t) : ecKey_(nullptr) {}

  bool operator!=(std::nullptr_t) const {
    return ecKey_ != nullptr;
  }

  bool operator==(std::nullptr_t) const {
    return ecKey_ == nullptr;
  }

  operator bool() const {
    return ecKey_ != nullptr;
  }

  explicit EcKey(EC_KEY* ecKey) noexcept : ecKey_(UniquePtr<EC_KEY>(ecKey)) {}

  void swap(EcKey& ecKey) noexcept {
    ecKey_.swap(ecKey.ecKey_);
  }

  EC_KEY* release() noexcept {
    return ecKey_.release();
  }

 private:
  UniquePtr<EC_KEY> ecKey_;
};
} // namespace meta_crypto::osslpp
