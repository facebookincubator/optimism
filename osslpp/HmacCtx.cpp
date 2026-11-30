// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "meta_crypto/osslpp/HmacCtx.h"

#include <openssl/hmac.h>

namespace meta_crypto::osslpp {
bool HmacCtx::init(const EVP_MD* md, std::span<const uint8_t> key) noexcept {
  return init(md, key.data(), key.size());
}
bool HmacCtx::init(
    const EVP_MD* md,
    const uint8_t* key,
    size_t key_size) noexcept {
  if (0 ==
      HMAC_Init_ex(ctx_.get(), key, static_cast<int>(key_size), md, nullptr)) {
    return false;
  }
  return true;
}
bool HmacCtx::initEx(
    const EVP_MD* md,
    std::span<const uint8_t> key,
    ENGINE* impl) noexcept {
  return initEx(md, key.data(), key.size(), impl);
}
bool HmacCtx::initEx(
    const EVP_MD* md,
    const uint8_t* key,
    size_t key_size,
    ENGINE* impl) noexcept {
  if (0 ==
      HMAC_Init_ex(ctx_.get(), key, static_cast<int>(key_size), md, impl)) {
    return false;
  }
  return true;
}
bool HmacCtx::update(std::span<const uint8_t> data) noexcept {
  return update(data.data(), data.size());
}
bool HmacCtx::update(const uint8_t* data, size_t data_size) noexcept {
  if (0 == HMAC_Update(ctx_.get(), data, data_size)) {
    return false;
  }
  return true;
}
bool HmacCtx::final(std::span<uint8_t> md, uint32_t* md_size) noexcept {
  return final(md.data(), md_size);
}
bool HmacCtx::final(uint8_t* md, uint32_t* md_size) noexcept {
  if (0 == HMAC_Final(ctx_.get(), md, md_size)) {
    return false;
  }
  return true;
}
bool HmacCtx::reset() noexcept {
  if (0 == HMAC_CTX_reset(ctx_.get())) {
    return false;
  }
  return true;
}
size_t HmacCtx::size() const noexcept {
  return HMAC_size(ctx_.get());
}
const EVP_MD* HmacCtx::getMd() const noexcept {
  return HMAC_CTX_get_md(ctx_.get());
}
void HmacCtx::setFlags(unsigned long flags) noexcept {
  HMAC_CTX_set_flags(ctx_.get(), flags);
}
HmacCtx HmacCtx::copy() const noexcept {
  HmacCtx result;
  if (0 == HMAC_CTX_copy(result.ctx_.get(), ctx_.get())) {
    return HmacCtx(nullptr);
  }
  return result;
}

} // namespace meta_crypto::osslpp
