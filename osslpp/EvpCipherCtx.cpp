// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "meta_crypto/osslpp/EvpCipherCtx.h"

#include <openssl/evp.h>

#include "meta_crypto/util/Port.h"

namespace meta_crypto::osslpp {
/* static */ std::unique_ptr<EvpCipherCtx> EvpCipherCtx::make() noexcept {
  return std::make_unique<EvpCipherCtx>(MakeUnique<EVP_CIPHER_CTX>());
}
/* static */ std::unique_ptr<EvpCipherCtx> EvpCipherCtx::wrap(
    EVP_CIPHER_CTX* ctx) noexcept {
  return std::make_unique<EvpCipherCtx>(UniquePtr<EVP_CIPHER_CTX>(ctx));
}
bool EvpCipherCtx::encryptInitAes128Cbc() noexcept {
  return encryptInitType(EVP_aes_128_cbc());
}
bool EvpCipherCtx::encryptInitAes128Cbc(
    std::span<const uint8_t> key,
    std::span<const uint8_t> nonce) noexcept {
  return encryptInit(EVP_aes_128_cbc(), key, nonce);
}
bool EvpCipherCtx::encryptInitAes128Cbc(
    const uint8_t* key,
    size_t key_size,
    const uint8_t* nonce,
    size_t nonce_size) noexcept {
  return encryptInit(EVP_aes_128_cbc(), key, key_size, nonce, nonce_size);
}
bool EvpCipherCtx::encryptInitAes256Cbc() noexcept {
  return encryptInitType(EVP_aes_256_cbc());
}
bool EvpCipherCtx::encryptInitAes256Cbc(
    std::span<const uint8_t> key,
    std::span<const uint8_t> nonce) noexcept {
  return encryptInit(EVP_aes_256_cbc(), key, nonce);
}
bool EvpCipherCtx::encryptInitAes256Cbc(
    const uint8_t* key,
    size_t key_size,
    const uint8_t* nonce,
    size_t nonce_size) noexcept {
  return encryptInit(EVP_aes_256_cbc(), key, key_size, nonce, nonce_size);
}
bool EvpCipherCtx::encryptInit(
    const EVP_CIPHER* type,
    std::span<const uint8_t> key,
    std::span<const uint8_t> nonce) noexcept {
  return encryptInit(type, key.data(), key.size(), nonce.data(), nonce.size());
}
bool EvpCipherCtx::encryptInit(
    const EVP_CIPHER* type,
    const uint8_t* key,
    size_t key_size,
    const uint8_t* nonce,
    size_t nonce_size) noexcept {
  if (meta_crypto::cmp_not_equal(
          key_size, static_cast<size_t>(EVP_CIPHER_key_length(type)))) {
    return false;
  }
  if (0 == EVP_EncryptInit_ex(ctx_.get(), type, nullptr, key, nonce)) {
    return false;
  }
  if (meta_crypto::cmp_not_equal(
          nonce_size,
          static_cast<size_t>(EVP_CIPHER_CTX_iv_length(ctx_.get())))) {
    return false;
  }
  return true;
}
bool EvpCipherCtx::decryptInitAes128Cbc() noexcept {
  return decryptInitType(EVP_aes_128_cbc());
}
bool EvpCipherCtx::decryptInitAes128Cbc(
    std::span<const uint8_t> key,
    std::span<const uint8_t> nonce) noexcept {
  return decryptInit(EVP_aes_128_cbc(), key, nonce);
}
bool EvpCipherCtx::decryptInitAes128Cbc(
    const uint8_t* key,
    size_t key_size,
    const uint8_t* nonce,
    size_t nonce_size) noexcept {
  return decryptInit(EVP_aes_128_cbc(), key, key_size, nonce, nonce_size);
}
bool EvpCipherCtx::decryptInitAes256Cbc() noexcept {
  return decryptInitType(EVP_aes_256_cbc());
}
bool EvpCipherCtx::decryptInitAes256Cbc(
    std::span<const uint8_t> key,
    std::span<const uint8_t> nonce) noexcept {
  return decryptInit(EVP_aes_256_cbc(), key, nonce);
}
bool EvpCipherCtx::decryptInitAes256Cbc(
    const uint8_t* key,
    size_t key_size,
    const uint8_t* nonce,
    size_t nonce_size) noexcept {
  return decryptInit(EVP_aes_256_cbc(), key, key_size, nonce, nonce_size);
}
bool EvpCipherCtx::decryptInit(
    const EVP_CIPHER* type,
    std::span<const uint8_t> key,
    std::span<const uint8_t> nonce) noexcept {
  return decryptInit(type, key.data(), key.size(), nonce.data(), nonce.size());
}
bool EvpCipherCtx::decryptInit(
    const EVP_CIPHER* type,
    const uint8_t* key,
    size_t key_size,
    const uint8_t* nonce,
    size_t nonce_size) noexcept {
  if (meta_crypto::cmp_not_equal(
          key_size, static_cast<size_t>(EVP_CIPHER_key_length(type)))) {
    return false;
  }
  if (0 == EVP_DecryptInit_ex(ctx_.get(), type, nullptr, key, nonce)) {
    return false;
  }
  if (meta_crypto::cmp_not_equal(
          nonce_size,
          static_cast<size_t>(EVP_CIPHER_CTX_iv_length(ctx_.get())))) {
    return false;
  }
  return true;
}
bool EvpCipherCtx::encryptInitAes128Ctr() noexcept {
  return encryptInitType(EVP_aes_128_ctr());
}
bool EvpCipherCtx::encryptInitAes128Ctr(
    std::span<const uint8_t> key,
    std::span<const uint8_t> nonce) noexcept {
  return encryptInit(EVP_aes_128_ctr(), key, nonce);
}
bool EvpCipherCtx::encryptInitAes128Ctr(
    const uint8_t* key,
    size_t key_size,
    const uint8_t* nonce,
    size_t nonce_size) noexcept {
  return encryptInit(EVP_aes_128_ctr(), key, key_size, nonce, nonce_size);
}
bool EvpCipherCtx::decryptInitAes128Ctr() noexcept {
  return decryptInitType(EVP_aes_128_ctr());
}
bool EvpCipherCtx::decryptInitAes128Ctr(
    std::span<const uint8_t> key,
    std::span<const uint8_t> nonce) noexcept {
  return decryptInit(EVP_aes_128_ctr(), key, nonce);
}
bool EvpCipherCtx::decryptInitAes128Ctr(
    const uint8_t* key,
    size_t key_size,
    const uint8_t* nonce,
    size_t nonce_size) noexcept {
  return decryptInit(EVP_aes_128_ctr(), key, key_size, nonce, nonce_size);
}
bool EvpCipherCtx::encryptInitAes256Ctr() noexcept {
  return encryptInitType(EVP_aes_256_ctr());
}
bool EvpCipherCtx::encryptInitAes256Ctr(
    std::span<const uint8_t> key,
    std::span<const uint8_t> nonce) noexcept {
  return encryptInit(EVP_aes_256_ctr(), key, nonce);
}
bool EvpCipherCtx::encryptInitAes256Ctr(
    const uint8_t* key,
    size_t key_size,
    const uint8_t* nonce,
    size_t nonce_size) noexcept {
  return encryptInit(EVP_aes_256_ctr(), key, key_size, nonce, nonce_size);
}
bool EvpCipherCtx::decryptInitAes256Ctr() noexcept {
  return decryptInitType(EVP_aes_256_ctr());
}
bool EvpCipherCtx::decryptInitAes256Ctr(
    std::span<const uint8_t> key,
    std::span<const uint8_t> nonce) noexcept {
  return decryptInit(EVP_aes_256_ctr(), key, nonce);
}
bool EvpCipherCtx::decryptInitAes256Ctr(
    const uint8_t* key,
    size_t key_size,
    const uint8_t* nonce,
    size_t nonce_size) noexcept {
  return decryptInit(EVP_aes_256_ctr(), key, key_size, nonce, nonce_size);
}
bool EvpCipherCtx::encryptInitAes128Gcm() noexcept {
  return encryptInitType(EVP_aes_128_gcm());
}
bool EvpCipherCtx::encryptInitAes128Gcm(
    std::span<const uint8_t> key,
    std::span<const uint8_t> nonce) noexcept {
  return encryptInit(EVP_aes_128_gcm(), key, nonce);
}
bool EvpCipherCtx::encryptInitAes128Gcm(
    const uint8_t* key,
    size_t key_size,
    const uint8_t* nonce,
    size_t nonce_size) noexcept {
  return encryptInit(EVP_aes_128_gcm(), key, key_size, nonce, nonce_size);
}
bool EvpCipherCtx::decryptInitAes128Gcm() noexcept {
  return decryptInitType(EVP_aes_128_gcm());
}
bool EvpCipherCtx::decryptInitAes128Gcm(
    std::span<const uint8_t> key,
    std::span<const uint8_t> nonce) noexcept {
  return decryptInit(EVP_aes_128_gcm(), key, nonce);
}
bool EvpCipherCtx::decryptInitAes128Gcm(
    const uint8_t* key,
    size_t key_size,
    const uint8_t* nonce,
    size_t nonce_size) noexcept {
  return decryptInit(EVP_aes_128_gcm(), key, key_size, nonce, nonce_size);
}
bool EvpCipherCtx::encryptInitAes256Gcm() noexcept {
  return encryptInitType(EVP_aes_256_gcm());
}
bool EvpCipherCtx::encryptInitAes256Gcm(
    std::span<const uint8_t> key,
    std::span<const uint8_t> nonce) noexcept {
  return encryptInit(EVP_aes_256_gcm(), key, nonce);
}
bool EvpCipherCtx::encryptInitAes256Gcm(
    const uint8_t* key,
    size_t key_size,
    const uint8_t* nonce,
    size_t nonce_size) noexcept {
  return encryptInit(EVP_aes_256_gcm(), key, key_size, nonce, nonce_size);
}
bool EvpCipherCtx::decryptInitAes256Gcm() noexcept {
  return decryptInitType(EVP_aes_256_gcm());
}
bool EvpCipherCtx::decryptInitAes256Gcm(
    std::span<const uint8_t> key,
    std::span<const uint8_t> nonce) noexcept {
  return decryptInit(EVP_aes_256_gcm(), key, nonce);
}
bool EvpCipherCtx::decryptInitAes256Gcm(
    const uint8_t* key,
    size_t key_size,
    const uint8_t* nonce,
    size_t nonce_size) noexcept {
  return decryptInit(EVP_aes_256_gcm(), key, key_size, nonce, nonce_size);
}
bool EvpCipherCtx::encryptInitType(const EVP_CIPHER* type) noexcept {
  if (0 == EVP_EncryptInit_ex(ctx_.get(), type, nullptr, nullptr, nullptr)) {
    return false;
  }
  return true;
}
bool EvpCipherCtx::decryptInitType(const EVP_CIPHER* type) noexcept {
  if (0 == EVP_DecryptInit_ex(ctx_.get(), type, nullptr, nullptr, nullptr)) {
    return false;
  }
  return true;
}
bool EvpCipherCtx::encryptInitKey(std::span<const uint8_t> key) noexcept {
  return encryptInitKey(key.data(), key.size());
}
bool EvpCipherCtx::encryptInitKey(
    const uint8_t* key,
    size_t key_size) noexcept {
  if (meta_crypto::cmp_not_equal(
          key_size,
          static_cast<size_t>(EVP_CIPHER_CTX_key_length(ctx_.get())))) {
    return false;
  }
  if (0 == EVP_EncryptInit_ex(ctx_.get(), nullptr, nullptr, key, nullptr)) {
    return false;
  }
  return true;
}
bool EvpCipherCtx::decryptInitKey(std::span<const uint8_t> key) noexcept {
  return decryptInitKey(key.data(), key.size());
}
bool EvpCipherCtx::decryptInitKey(
    const uint8_t* key,
    size_t key_size) noexcept {
  if (meta_crypto::cmp_not_equal(
          key_size,
          static_cast<size_t>(EVP_CIPHER_CTX_key_length(ctx_.get())))) {
    return false;
  }
  if (0 == EVP_DecryptInit_ex(ctx_.get(), nullptr, nullptr, key, nullptr)) {
    return false;
  }
  return true;
}
bool EvpCipherCtx::encryptInitNonce(std::span<const uint8_t> nonce) noexcept {
  return encryptInitNonce(nonce.data(), nonce.size());
}
bool EvpCipherCtx::encryptInitNonce(
    const uint8_t* nonce,
    size_t nonce_size) noexcept {
  if (meta_crypto::cmp_not_equal(
          nonce_size,
          static_cast<size_t>(EVP_CIPHER_CTX_iv_length(ctx_.get())))) {
    return false;
  }
  if (0 == EVP_EncryptInit_ex(ctx_.get(), nullptr, nullptr, nullptr, nonce)) {
    return false;
  }
  return true;
}
bool EvpCipherCtx::decryptInitNonce(std::span<const uint8_t> nonce) noexcept {
  return decryptInitNonce(nonce.data(), nonce.size());
}
bool EvpCipherCtx::decryptInitNonce(
    const uint8_t* nonce,
    size_t nonce_size) noexcept {
  if (meta_crypto::cmp_not_equal(
          nonce_size,
          static_cast<size_t>(EVP_CIPHER_CTX_iv_length(ctx_.get())))) {
    return false;
  }
  if (0 == EVP_DecryptInit_ex(ctx_.get(), nullptr, nullptr, nullptr, nonce)) {
    return false;
  }
  return true;
}
bool EvpCipherCtx::setNonceLength(size_t nonce_size) noexcept {
  return 0 !=
      EVP_CIPHER_CTX_ctrl(
             ctx_.get(),
             EVP_CTRL_GCM_SET_IVLEN,
             static_cast<int>(nonce_size),
             nullptr);
}
bool EvpCipherCtx::updateAad(std::span<const uint8_t> input) noexcept {
  return updateAad(input.data(), input.size());
}
bool EvpCipherCtx::updateAad(const uint8_t* input, size_t input_size) noexcept {
  int32_t output_size = 0;
  if (0 ==
      EVP_CipherUpdate(
          ctx_.get(),
          nullptr,
          &output_size,
          input,
          static_cast<int32_t>(input_size))) {
    return false;
  }
  return true;
}
bool EvpCipherCtx::update(
    std::span<const uint8_t> input,
    std::span<uint8_t> output,
    int32_t* output_size) noexcept {
  *output_size = static_cast<int32_t>(output.size());
  return update(
      input.data(),
      input.size(),
      0 == *output_size ? nullptr : output.data(),
      output_size);
}
bool EvpCipherCtx::update(
    const uint8_t* input,
    size_t input_size,
    uint8_t* output,
    int32_t* output_size) noexcept {
  if (0 ==
      EVP_CipherUpdate(
          ctx_.get(),
          output,
          output_size,
          input,
          static_cast<int32_t>(input_size))) {
    return false;
  }
  return true;
}
bool EvpCipherCtx::doFinal(
    std::span<uint8_t> output,
    int32_t* output_size) noexcept {
  *output_size = static_cast<int32_t>(output.size());
  return doFinal(0 == *output_size ? nullptr : output.data(), output_size);
}
bool EvpCipherCtx::doFinal(uint8_t* output, int32_t* output_size) noexcept {
  if (0 == EVP_CipherFinal(ctx_.get(), output, output_size)) {
    return false;
  }
  return true;
}
bool EvpCipherCtx::doFinal() noexcept {
  int32_t output_size = 0;
  if (0 == EVP_CipherFinal(ctx_.get(), nullptr, &output_size)) {
    return false;
  }
  return true;
}
bool EvpCipherCtx::getTag(std::span<uint8_t> tag) noexcept {
  return getTag(tag.data(), tag.size());
}
bool EvpCipherCtx::getTag(uint8_t* tag, size_t tag_size) noexcept {
  return EVP_CIPHER_CTX_ctrl(
      ctx_.get(), EVP_CTRL_AEAD_GET_TAG, static_cast<int32_t>(tag_size), tag);
}
bool EvpCipherCtx::setTag(std::span<const uint8_t> tag) noexcept {
  return setTag(tag.data(), tag.size());
}
bool EvpCipherCtx::setTag(const uint8_t* tag, size_t tag_size) noexcept {
  // Openssl does not offer a const-typed version of this ctrl function. The
  // supported way to pass const pointers is to cast away the const.
  auto mutable_tag_ptr = const_cast<uint8_t*>(tag);
  return EVP_CIPHER_CTX_ctrl(
      ctx_.get(),
      EVP_CTRL_AEAD_SET_TAG,
      static_cast<int32_t>(tag_size),
      mutable_tag_ptr);
}
size_t EvpCipherCtx::blockSize() const noexcept {
  return static_cast<size_t>(EVP_CIPHER_CTX_block_size(ctx_.get()));
}
std::unique_ptr<EvpCipherCtx> EvpCipherCtx::copy() const noexcept {
  auto result = EvpCipherCtx::make();
  if (0 == EVP_CIPHER_CTX_copy(result->ctx_.get(), ctx_.get())) {
    return nullptr;
  }
  return result;
}
void EvpCipherCtx::setPadding(bool enablePadding) noexcept {
  EVP_CIPHER_CTX_set_padding(ctx_.get(), enablePadding);
}

void EvpCipherCtx::setWrapAllow(bool allow) noexcept {
  if (allow) {
    EVP_CIPHER_CTX_set_flags(ctx_.get(), EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
  } else {
    EVP_CIPHER_CTX_clear_flags(ctx_.get(), EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
  }
}

} // namespace meta_crypto::osslpp
