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

#include "meta_crypto/osslpp/smartpointers/EvpPkey.h"

namespace meta_crypto::osslpp {

// Forward declaration
class Rsa;

class EvpPkey {
 public:
  // Ergonomic APIs
  //
  // Prefer to call these APIs when possible.
  EvpPkey() noexcept : pkey_(MakeUnique<EVP_PKEY>()) {}

  // Constructor that takes ownership of an EVP_PKEY* pointer
  explicit EvpPkey(EVP_PKEY* evppkey) noexcept
      : pkey_(UniquePtr<EVP_PKEY>(evppkey)) {}

  // Constructor that takes the Rsa wrapper and calls EVP_PKEY_assign.
  // Takes ownership of the RSA key on success.
  explicit EvpPkey(Rsa&& rsa) noexcept;

  // Static factory method that duplicates the key by incrementing the
  // reference count
  static EvpPkey dup_from(EVP_PKEY* pkey) noexcept;

  // Static factory method to create from X509 public key
  static EvpPkey fromX509PubKey(X509* x509) noexcept;

  // PEM/DER I/O operations
  static EvpPkey readBioPrivateKey(BIO* bio) noexcept;
  static EvpPkey readBioPubKey(BIO* bio) noexcept;
  static EvpPkey
  d2iPrivateKey(int type, const unsigned char** pp, long length) noexcept;
  static EvpPkey d2iPubKey(const unsigned char** pp, long length) noexcept;

  bool writeBioPrivateKey(BIO* bio) const noexcept;
  bool writeBioPubKey(BIO* bio) const noexcept;
  bool writeBioPkcs8PrivateKey(BIO* bio) const noexcept;

  // Key type and properties
  int id() const noexcept;
  int baseId() const noexcept;
  int bits() const noexcept;
  int securityBits() const noexcept;
  int size() const noexcept;
  int type() const noexcept;

  bool setType(int type) noexcept;
  bool setTypeStr(const char* str, int len) noexcept;

  // Key assignment
  bool assign(int type, void* key) noexcept;
  void* get0() const noexcept;

  // RSA operations
  bool set1Rsa(RSA* key) noexcept;
  const RSA* get0Rsa() const noexcept;
  RSA* get1Rsa() const noexcept;

  // DSA operations
  bool set1Dsa(DSA* key) noexcept;
  const DSA* get0Dsa() const noexcept;
  DSA* get1Dsa() const noexcept;

  // DH operations
  bool set1Dh(DH* key) noexcept;
  const DH* get0Dh() const noexcept;
  DH* get1Dh() const noexcept;

  // EC operations
  bool set1EcKey(EC_KEY* key) noexcept;
  const EC_KEY* get0EcKey() const noexcept;
  EC_KEY* get1EcKey() const noexcept;

  // Key comparison - overloads for both const EvpPkey& and const EVP_PKEY*
  int cmp(const EvpPkey& other) const noexcept;
  int cmp(const EVP_PKEY* other) const noexcept;
  int cmpParameters(const EvpPkey& other) const noexcept;
  int cmpParameters(const EVP_PKEY* other) const noexcept;

  // Parameter operations - overloads for both const EvpPkey& and const
  // EVP_PKEY*
  bool copyParameters(const EvpPkey& from) noexcept;
  bool copyParameters(const EVP_PKEY* from) noexcept;
  int missingParameters() const noexcept;
  int saveParameters(int mode) noexcept;

  // Print operations
  bool printPublic(BIO* out, int indent, ASN1_PCTX* pctx) const noexcept;
  bool printPrivate(BIO* out, int indent, ASN1_PCTX* pctx) const noexcept;
  bool printParams(BIO* out, int indent, ASN1_PCTX* pctx) const noexcept;

  // Digest operations
  bool getDefaultDigestNid(int* pnid) noexcept;

  // Raw key operations
  bool getRawPrivateKey(std::span<uint8_t> priv, size_t* len) const noexcept;
  bool getRawPrivateKey(uint8_t* priv, size_t* len) const noexcept;

  bool getRawPublicKey(std::span<uint8_t> pub, size_t* len) const noexcept;
  bool getRawPublicKey(uint8_t* pub, size_t* len) const noexcept;

  // TLS encoded point operations
  bool set1TlsEncodedpoint(std::span<const uint8_t> pt) noexcept;
  bool set1TlsEncodedpoint(const uint8_t* pt, size_t ptlen) noexcept;

  size_t get1TlsEncodedpoint(uint8_t** ppt) noexcept;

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

  EVP_PKEY* get() const noexcept {
    return pkey_.get();
  }

  // Releases ownership of the underlying EVP_PKEY pointer and returns it.
  // After calling release(), the EvpPkey object will be null and the caller
  // is responsible for freeing the returned pointer.
  EVP_PKEY* release() noexcept {
    return pkey_.release();
  }

  EVP_PKEY* get_const_correct() noexcept {
    return pkey_.get();
  }

  const EVP_PKEY* get_const_correct() const noexcept {
    return pkey_.get();
  }

  // Compatibility APIs
  //
  // These APIs can be used to convert to/from other openssl smart pointers.
  explicit EvpPkey(UniquePtr<EVP_PKEY> pkey) noexcept
      : pkey_(std::move(pkey)) {}

  template <class Deleter>
  explicit EvpPkey(std::unique_ptr<EVP_PKEY, Deleter> pkey) noexcept
      : pkey_(UniquePtr<EVP_PKEY>(pkey.release())) {}

  operator UniquePtr<EVP_PKEY>() && noexcept {
    return std::move(pkey_);
  }

  template <class Deleter>
  operator std::unique_ptr<EVP_PKEY, Deleter>() && noexcept {
    return std::unique_ptr<EVP_PKEY, Deleter>(pkey_.release());
  }

  /* implicit */ EvpPkey(std::nullptr_t) : pkey_(nullptr) {}

  bool operator!=(std::nullptr_t) const {
    return pkey_ != nullptr;
  }

  bool operator==(std::nullptr_t) const {
    return pkey_ == nullptr;
  }

  operator bool() const {
    return pkey_ != nullptr;
  }

  static EvpPkey newRawPrivateKey(
      int type,
      std::span<const uint8_t> priv) noexcept;
  static EvpPkey
  newRawPrivateKey(int type, const uint8_t* priv, size_t len) noexcept;

  static EvpPkey newRawPublicKey(
      int type,
      std::span<const uint8_t> pub) noexcept;
  static EvpPkey
  newRawPublicKey(int type, const uint8_t* pub, size_t len) noexcept;

  static EvpPkey newMacKey(int type, std::span<const uint8_t> key) noexcept;
  static EvpPkey newMacKey(int type, const uint8_t* key, int keylen) noexcept;

  static EvpPkey newCmacKey(
      std::span<const uint8_t> priv,
      const EVP_CIPHER* cipher) noexcept;
  static EvpPkey newCmacKey(
      const uint8_t* priv,
      size_t len,
      const EVP_CIPHER* cipher) noexcept;

  // Deprecated overloads with ENGINE* parameter - use the versions without
  // ENGINE
  static EvpPkey
  newRawPrivateKey(int type, ENGINE* e, std::span<const uint8_t> priv) noexcept;
  static EvpPkey newRawPrivateKey(
      int type,
      ENGINE* e,
      const uint8_t* priv,
      size_t len) noexcept;

  static EvpPkey
  newRawPublicKey(int type, ENGINE* e, std::span<const uint8_t> pub) noexcept;
  static EvpPkey
  newRawPublicKey(int type, ENGINE* e, const uint8_t* pub, size_t len) noexcept;

  static EvpPkey
  newMacKey(int type, ENGINE* e, std::span<const uint8_t> key) noexcept;
  static EvpPkey
  newMacKey(int type, ENGINE* e, const uint8_t* key, int keylen) noexcept;

  static EvpPkey newCmacKey(
      ENGINE* e,
      std::span<const uint8_t> priv,
      const EVP_CIPHER* cipher) noexcept;
  static EvpPkey newCmacKey(
      ENGINE* e,
      const uint8_t* priv,
      size_t len,
      const EVP_CIPHER* cipher) noexcept;

 private:
  UniquePtr<EVP_PKEY> pkey_;
};
} // namespace meta_crypto::osslpp
