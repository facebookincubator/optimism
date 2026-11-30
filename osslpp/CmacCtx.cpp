// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "meta_crypto/osslpp/CmacCtx.h"

#include <openssl/cmac.h>

namespace meta_crypto::osslpp {

bool CmacCtx::init(
    std::span<const uint8_t> key,
    const EVP_CIPHER* type) noexcept {
  return init(key.data(), key.size(), type);
}
bool CmacCtx::init(
    const uint8_t* key,
    size_t key_size,
    const EVP_CIPHER* type) noexcept {
  return 0 != CMAC_Init(ctx_.get(), key, key_size, type, /* impl= */ nullptr);
}

bool CmacCtx::initAes128Cbc(std::span<const uint8_t> key) noexcept {
  return initAes128Cbc(key.data(), key.size());
}
bool CmacCtx::initAes128Cbc(const uint8_t* key, size_t key_size) noexcept {
  return init(key, key_size, EVP_aes_128_cbc());
}

bool CmacCtx::initAes256Cbc(std::span<const uint8_t> key) noexcept {
  return initAes256Cbc(key.data(), key.size());
}

bool CmacCtx::initAes256Cbc(const uint8_t* key, size_t key_size) noexcept {
  return init(key, key_size, EVP_aes_256_cbc());
}

bool CmacCtx::update(std::span<const uint8_t> message) noexcept {
  return update(message.data(), message.size());
}

bool CmacCtx::update(const uint8_t* message, size_t message_size) noexcept {
  return 0 != CMAC_Update(ctx_.get(), message, message_size);
}

bool CmacCtx::final_(std::span<uint8_t> tag, size_t* tag_size_out) noexcept {
  *tag_size_out = tag.size();
  return final_(tag.data(), tag_size_out);
}

bool CmacCtx::final_(uint8_t* tag, size_t* tag_size_out) noexcept {
  *tag_size_out = 0;
  return 0 != CMAC_Final(ctx_.get(), tag, tag_size_out);
}

} // namespace meta_crypto::osslpp
