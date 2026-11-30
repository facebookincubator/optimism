// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "meta_crypto/osslpp/Digest.h"

#include <openssl/evp.h>

namespace meta_crypto::osslpp {

namespace {

template <size_t N>
std::optional<std::array<uint8_t, N>> oneShot(
    const EVP_MD* type,
    std::span<const uint8_t> data) noexcept {
  std::array<uint8_t, N> out{};
  uint32_t size = 0;
  if (!digest(type, data, out, &size) || size != N) {
    return std::nullopt;
  }
  return out;
}

} // namespace

bool digest(
    const EVP_MD* type,
    std::span<const uint8_t> data,
    std::span<uint8_t> md,
    uint32_t* size) noexcept {
  if (type == nullptr || size == nullptr) {
    return false;
  }
  const int required = EVP_MD_size(type);
  if (required <= 0 || md.size() < static_cast<size_t>(required)) {
    return false;
  }
  EvpMdCtx ctx;
  if (!ctx) {
    return false;
  }
  return ctx.digestInit(type) && ctx.digestUpdate(data) &&
      ctx.digestFinal(md, size);
}

std::optional<std::array<uint8_t, kMd5DigestSize>> digestMd5(
    std::span<const uint8_t> data) noexcept {
  return oneShot<kMd5DigestSize>(EVP_md5(), data);
}

std::optional<std::array<uint8_t, kSha1DigestSize>> digestSha1(
    std::span<const uint8_t> data) noexcept {
  return oneShot<kSha1DigestSize>(EVP_sha1(), data);
}

std::optional<std::array<uint8_t, kSha224DigestSize>> digestSha224(
    std::span<const uint8_t> data) noexcept {
  return oneShot<kSha224DigestSize>(EVP_sha224(), data);
}

std::optional<std::array<uint8_t, kSha256DigestSize>> digestSha256(
    std::span<const uint8_t> data) noexcept {
  return oneShot<kSha256DigestSize>(EVP_sha256(), data);
}

std::optional<std::array<uint8_t, kSha384DigestSize>> digestSha384(
    std::span<const uint8_t> data) noexcept {
  return oneShot<kSha384DigestSize>(EVP_sha384(), data);
}

std::optional<std::array<uint8_t, kSha512DigestSize>> digestSha512(
    std::span<const uint8_t> data) noexcept {
  return oneShot<kSha512DigestSize>(EVP_sha512(), data);
}

std::optional<std::array<uint8_t, kSha512_256DigestSize>> digestSha512_256(
    std::span<const uint8_t> data) noexcept {
  return oneShot<kSha512_256DigestSize>(EVP_sha512_256(), data);
}

std::optional<std::array<uint8_t, kSha3_256DigestSize>> digestSha3_256(
    std::span<const uint8_t> data) noexcept {
  return oneShot<kSha3_256DigestSize>(EVP_sha3_256(), data);
}

Digest::Digest(const EVP_MD* type) noexcept
    : ctx_(), ok_(type != nullptr && ctx_ && ctx_.digestInit(type)) {}

Digest Digest::initMd5() noexcept {
  return Digest(EVP_md5());
}

Digest Digest::initSha1() noexcept {
  return Digest(EVP_sha1());
}

Digest Digest::initSha224() noexcept {
  return Digest(EVP_sha224());
}

Digest Digest::initSha256() noexcept {
  return Digest(EVP_sha256());
}

Digest Digest::initSha384() noexcept {
  return Digest(EVP_sha384());
}

Digest Digest::initSha512() noexcept {
  return Digest(EVP_sha512());
}

Digest Digest::initSha512_256() noexcept {
  return Digest(EVP_sha512_256());
}

Digest Digest::initSha3_256() noexcept {
  return Digest(EVP_sha3_256());
}

Digest& Digest::update(std::span<const uint8_t> data) noexcept {
  return update(data.data(), data.size());
}

Digest& Digest::update(const void* data, size_t count) noexcept {
  ok_ = ok_ && ctx_.digestUpdate(data, count);
  return *this;
}

bool Digest::finish(std::span<uint8_t> md, uint32_t* size) noexcept {
  if (!ok_ || size == nullptr) {
    return false;
  }
  const int required = EVP_MD_size(ctx_.md());
  if (required <= 0 || md.size() < static_cast<size_t>(required)) {
    ok_ = false;
    return false;
  }
  ok_ = ctx_.digestFinal(md, size);
  return ok_;
}

} // namespace meta_crypto::osslpp
