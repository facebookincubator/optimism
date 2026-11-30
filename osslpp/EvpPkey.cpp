// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "meta_crypto/osslpp/EvpPkey.h"

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include "meta_crypto/osslpp/Rsa.h"

namespace meta_crypto::osslpp {

EvpPkey::EvpPkey(Rsa&& rsa) noexcept : pkey_(MakeUnique<EVP_PKEY>()) {
  if (pkey_ == nullptr) {
    return;
  }
  RSA* rsa_ptr = rsa.get();
  // EVP_PKEY_assign takes ownership of rsa_ptr on success
  if (EVP_PKEY_assign(pkey_.get(), EVP_PKEY_RSA, rsa_ptr) != 1) {
    // On failure, don't release ownership from Rsa - it will clean up
    pkey_.reset();
    return;
  }
  // On success, release ownership from the Rsa wrapper since EVP_PKEY now owns
  // it
  (void)rsa.release();
}

/* static */ EvpPkey EvpPkey::dup_from(EVP_PKEY* pkey) noexcept {
  if (pkey == nullptr) {
    return EvpPkey(nullptr);
  }
  if (EVP_PKEY_up_ref(pkey) != 1) {
    return EvpPkey(nullptr);
  }
  return EvpPkey(pkey);
}

/* static */ EvpPkey EvpPkey::fromX509PubKey(X509* x509) noexcept {
  if (x509 == nullptr) {
    return EvpPkey(nullptr);
  }
  EVP_PKEY* pkey = X509_get_pubkey(x509);
  if (pkey == nullptr) {
    return EvpPkey(nullptr);
  }
  return EvpPkey(pkey);
}

/* static */ EvpPkey EvpPkey::readBioPrivateKey(BIO* bio) noexcept {
  EVP_PKEY* pkey = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
  if (pkey == nullptr) {
    return EvpPkey(nullptr);
  }
  return EvpPkey(pkey);
}

/* static */ EvpPkey EvpPkey::readBioPubKey(BIO* bio) noexcept {
  EVP_PKEY* pkey = PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
  if (pkey == nullptr) {
    return EvpPkey(nullptr);
  }
  return EvpPkey(pkey);
}

/* static */ EvpPkey EvpPkey::d2iPrivateKey(
    int type,
    const unsigned char** pp,
    long length) noexcept {
  EVP_PKEY* pkey = d2i_PrivateKey(type, nullptr, pp, length);
  if (pkey == nullptr) {
    return EvpPkey(nullptr);
  }
  return EvpPkey(pkey);
}

/* static */ EvpPkey EvpPkey::d2iPubKey(
    const unsigned char** pp,
    long length) noexcept {
  EVP_PKEY* pkey = d2i_PUBKEY(nullptr, pp, length);
  if (pkey == nullptr) {
    return EvpPkey(nullptr);
  }
  return EvpPkey(pkey);
}

bool EvpPkey::writeBioPrivateKey(BIO* bio) const noexcept {
  return PEM_write_bio_PrivateKey(
             bio, pkey_.get(), nullptr, nullptr, 0, nullptr, nullptr) == 1;
}

bool EvpPkey::writeBioPubKey(BIO* bio) const noexcept {
  return PEM_write_bio_PUBKEY(bio, pkey_.get()) == 1;
}

bool EvpPkey::writeBioPkcs8PrivateKey(BIO* bio) const noexcept {
  return PEM_write_bio_PKCS8PrivateKey(
             bio, pkey_.get(), nullptr, nullptr, 0, nullptr, nullptr) == 1;
}

/* static */ EvpPkey EvpPkey::newRawPrivateKey(
    int type,
    std::span<const uint8_t> priv) noexcept {
  return newRawPrivateKey(type, nullptr, priv.data(), priv.size());
}

/* static */ EvpPkey
EvpPkey::newRawPrivateKey(int type, const uint8_t* priv, size_t len) noexcept {
  return newRawPrivateKey(type, nullptr, priv, len);
}

/* static */ EvpPkey EvpPkey::newRawPrivateKey(
    int type,
    ENGINE* e,
    std::span<const uint8_t> priv) noexcept {
  return newRawPrivateKey(type, e, priv.data(), priv.size());
}

/* static */ EvpPkey EvpPkey::newRawPrivateKey(
    int type,
    ENGINE* e,
    const uint8_t* priv,
    size_t len) noexcept {
  EVP_PKEY* pkey = EVP_PKEY_new_raw_private_key(type, e, priv, len);
  if (pkey == nullptr) {
    return EvpPkey(nullptr);
  }
  return EvpPkey(pkey);
}

/* static */ EvpPkey EvpPkey::newRawPublicKey(
    int type,
    std::span<const uint8_t> pub) noexcept {
  return newRawPublicKey(type, nullptr, pub.data(), pub.size());
}

/* static */ EvpPkey
EvpPkey::newRawPublicKey(int type, const uint8_t* pub, size_t len) noexcept {
  return newRawPublicKey(type, nullptr, pub, len);
}

/* static */ EvpPkey EvpPkey::newRawPublicKey(
    int type,
    ENGINE* e,
    std::span<const uint8_t> pub) noexcept {
  return newRawPublicKey(type, e, pub.data(), pub.size());
}

/* static */ EvpPkey EvpPkey::newRawPublicKey(
    int type,
    ENGINE* e,
    const uint8_t* pub,
    size_t len) noexcept {
  EVP_PKEY* pkey = EVP_PKEY_new_raw_public_key(type, e, pub, len);
  if (pkey == nullptr) {
    return EvpPkey(nullptr);
  }
  return EvpPkey(pkey);
}

/* static */ EvpPkey EvpPkey::newMacKey(
    int type,
    std::span<const uint8_t> key) noexcept {
  return newMacKey(type, nullptr, key.data(), static_cast<int>(key.size()));
}

/* static */ EvpPkey
EvpPkey::newMacKey(int type, const uint8_t* key, int keylen) noexcept {
  return newMacKey(type, nullptr, key, keylen);
}

/* static */ EvpPkey
EvpPkey::newMacKey(int type, ENGINE* e, std::span<const uint8_t> key) noexcept {
  return newMacKey(type, e, key.data(), static_cast<int>(key.size()));
}

/* static */ EvpPkey EvpPkey::newMacKey(
    int type,
    ENGINE* e,
    const uint8_t* key,
    int keylen) noexcept {
  EVP_PKEY* pkey = EVP_PKEY_new_mac_key(type, e, key, keylen);
  if (pkey == nullptr) {
    return EvpPkey(nullptr);
  }
  return EvpPkey(pkey);
}

/* static */ EvpPkey EvpPkey::newCmacKey(
    std::span<const uint8_t> priv,
    const EVP_CIPHER* cipher) noexcept {
  return newCmacKey(nullptr, priv.data(), priv.size(), cipher);
}

/* static */ EvpPkey EvpPkey::newCmacKey(
    const uint8_t* priv,
    size_t len,
    const EVP_CIPHER* cipher) noexcept {
  return newCmacKey(nullptr, priv, len, cipher);
}

/* static */ EvpPkey EvpPkey::newCmacKey(
    ENGINE* e,
    std::span<const uint8_t> priv,
    const EVP_CIPHER* cipher) noexcept {
  return newCmacKey(e, priv.data(), priv.size(), cipher);
}

/* static */ EvpPkey EvpPkey::newCmacKey(
    ENGINE* e,
    const uint8_t* priv,
    size_t len,
    const EVP_CIPHER* cipher) noexcept {
  EVP_PKEY* pkey = EVP_PKEY_new_CMAC_key(e, priv, len, cipher);
  if (pkey == nullptr) {
    return EvpPkey(nullptr);
  }
  return EvpPkey(pkey);
}

int EvpPkey::id() const noexcept {
  return EVP_PKEY_id(pkey_.get());
}

int EvpPkey::baseId() const noexcept {
  return EVP_PKEY_base_id(pkey_.get());
}

int EvpPkey::bits() const noexcept {
  return EVP_PKEY_bits(pkey_.get());
}

int EvpPkey::securityBits() const noexcept {
  return EVP_PKEY_security_bits(pkey_.get());
}

int EvpPkey::size() const noexcept {
  return EVP_PKEY_size(pkey_.get());
}

int EvpPkey::type() const noexcept {
  return EVP_PKEY_type(EVP_PKEY_id(pkey_.get()));
}

bool EvpPkey::setType(int type) noexcept {
  return EVP_PKEY_set_type(pkey_.get(), type) != 0;
}

bool EvpPkey::setTypeStr(const char* str, int len) noexcept {
  return EVP_PKEY_set_type_str(pkey_.get(), str, len) != 0;
}

bool EvpPkey::assign(int type, void* key) noexcept {
  return EVP_PKEY_assign(pkey_.get(), type, key) != 0;
}

void* EvpPkey::get0() const noexcept {
  return EVP_PKEY_get0(pkey_.get());
}

bool EvpPkey::set1Rsa(RSA* key) noexcept {
  return EVP_PKEY_set1_RSA(pkey_.get(), key) != 0;
}

const RSA* EvpPkey::get0Rsa() const noexcept {
  return EVP_PKEY_get0_RSA(pkey_.get());
}

RSA* EvpPkey::get1Rsa() const noexcept {
  return EVP_PKEY_get1_RSA(pkey_.get());
}

bool EvpPkey::set1Dsa(DSA* key) noexcept {
  return EVP_PKEY_set1_DSA(pkey_.get(), key) != 0;
}

const DSA* EvpPkey::get0Dsa() const noexcept {
  return EVP_PKEY_get0_DSA(pkey_.get());
}

DSA* EvpPkey::get1Dsa() const noexcept {
  return EVP_PKEY_get1_DSA(pkey_.get());
}

bool EvpPkey::set1Dh(DH* key) noexcept {
  return EVP_PKEY_set1_DH(pkey_.get(), key) != 0;
}

const DH* EvpPkey::get0Dh() const noexcept {
  return EVP_PKEY_get0_DH(pkey_.get());
}

DH* EvpPkey::get1Dh() const noexcept {
  return EVP_PKEY_get1_DH(pkey_.get());
}

bool EvpPkey::set1EcKey(EC_KEY* key) noexcept {
  return EVP_PKEY_set1_EC_KEY(pkey_.get(), key) != 0;
}

const EC_KEY* EvpPkey::get0EcKey() const noexcept {
  return EVP_PKEY_get0_EC_KEY(pkey_.get());
}

EC_KEY* EvpPkey::get1EcKey() const noexcept {
  return EVP_PKEY_get1_EC_KEY(pkey_.get());
}

int EvpPkey::cmp(const EvpPkey& other) const noexcept {
  return EVP_PKEY_cmp(pkey_.get(), other.pkey_.get());
}

int EvpPkey::cmp(const EVP_PKEY* other) const noexcept {
  return EVP_PKEY_cmp(pkey_.get(), other);
}

int EvpPkey::cmpParameters(const EvpPkey& other) const noexcept {
  return EVP_PKEY_cmp_parameters(pkey_.get(), other.pkey_.get());
}

int EvpPkey::cmpParameters(const EVP_PKEY* other) const noexcept {
  return EVP_PKEY_cmp_parameters(pkey_.get(), other);
}

bool EvpPkey::copyParameters(const EvpPkey& from) noexcept {
  return EVP_PKEY_copy_parameters(pkey_.get(), from.pkey_.get()) != 0;
}

bool EvpPkey::copyParameters(const EVP_PKEY* from) noexcept {
  return EVP_PKEY_copy_parameters(pkey_.get(), from) != 0;
}

int EvpPkey::missingParameters() const noexcept {
  return EVP_PKEY_missing_parameters(pkey_.get());
}

int EvpPkey::saveParameters(int mode) noexcept {
  return EVP_PKEY_save_parameters(pkey_.get(), mode);
}

bool EvpPkey::printPublic(BIO* out, int indent, ASN1_PCTX* pctx)
    const noexcept {
  return EVP_PKEY_print_public(out, pkey_.get(), indent, pctx) != 0;
}

bool EvpPkey::printPrivate(BIO* out, int indent, ASN1_PCTX* pctx)
    const noexcept {
  return EVP_PKEY_print_private(out, pkey_.get(), indent, pctx) != 0;
}

bool EvpPkey::printParams(BIO* out, int indent, ASN1_PCTX* pctx)
    const noexcept {
  return EVP_PKEY_print_params(out, pkey_.get(), indent, pctx) != 0;
}

bool EvpPkey::getDefaultDigestNid(int* pnid) noexcept {
  return EVP_PKEY_get_default_digest_nid(pkey_.get(), pnid) > 0;
}

bool EvpPkey::getRawPrivateKey(std::span<uint8_t> priv, size_t* len)
    const noexcept {
  return getRawPrivateKey(priv.data(), len);
}

bool EvpPkey::getRawPrivateKey(uint8_t* priv, size_t* len) const noexcept {
  return EVP_PKEY_get_raw_private_key(pkey_.get(), priv, len) != 0;
}

bool EvpPkey::getRawPublicKey(std::span<uint8_t> pub, size_t* len)
    const noexcept {
  return getRawPublicKey(pub.data(), len);
}

bool EvpPkey::getRawPublicKey(uint8_t* pub, size_t* len) const noexcept {
  return EVP_PKEY_get_raw_public_key(pkey_.get(), pub, len) != 0;
}

bool EvpPkey::set1TlsEncodedpoint(std::span<const uint8_t> pt) noexcept {
  return set1TlsEncodedpoint(pt.data(), pt.size());
}

bool EvpPkey::set1TlsEncodedpoint(const uint8_t* pt, size_t ptlen) noexcept {
  return EVP_PKEY_set1_tls_encodedpoint(pkey_.get(), pt, ptlen) != 0;
}

size_t EvpPkey::get1TlsEncodedpoint(uint8_t** ppt) noexcept {
  return EVP_PKEY_get1_tls_encodedpoint(pkey_.get(), ppt);
}

} // namespace meta_crypto::osslpp
