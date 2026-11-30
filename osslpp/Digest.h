// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <stddef.h>
#include <stdint.h>
#include <array>
#include <optional>
#include <span>

#include "meta_crypto/osslpp/EvpMdCtx.h"

namespace meta_crypto::osslpp {

inline constexpr size_t kMd5DigestSize = 16;
inline constexpr size_t kSha1DigestSize = 20;
inline constexpr size_t kSha224DigestSize = 28;
inline constexpr size_t kSha256DigestSize = 32;
inline constexpr size_t kSha384DigestSize = 48;
inline constexpr size_t kSha512DigestSize = 64;
inline constexpr size_t kSha512_256DigestSize = 32;
inline constexpr size_t kSha3_256DigestSize = 32;

bool digest(
    const EVP_MD* type,
    std::span<const uint8_t> data,
    std::span<uint8_t> md,
    uint32_t* size) noexcept;

std::optional<std::array<uint8_t, kMd5DigestSize>> digestMd5(
    std::span<const uint8_t> data) noexcept;
std::optional<std::array<uint8_t, kSha1DigestSize>> digestSha1(
    std::span<const uint8_t> data) noexcept;
std::optional<std::array<uint8_t, kSha224DigestSize>> digestSha224(
    std::span<const uint8_t> data) noexcept;
std::optional<std::array<uint8_t, kSha256DigestSize>> digestSha256(
    std::span<const uint8_t> data) noexcept;
std::optional<std::array<uint8_t, kSha384DigestSize>> digestSha384(
    std::span<const uint8_t> data) noexcept;
std::optional<std::array<uint8_t, kSha512DigestSize>> digestSha512(
    std::span<const uint8_t> data) noexcept;
std::optional<std::array<uint8_t, kSha512_256DigestSize>> digestSha512_256(
    std::span<const uint8_t> data) noexcept;
std::optional<std::array<uint8_t, kSha3_256DigestSize>> digestSha3_256(
    std::span<const uint8_t> data) noexcept;

// Streaming digest whose errors latch, so a chain of updates needs one check at
// the end rather than one per call.
class Digest {
 public:
  explicit Digest(const EVP_MD* type) noexcept;

  static Digest initMd5() noexcept;
  static Digest initSha1() noexcept;
  static Digest initSha224() noexcept;
  static Digest initSha256() noexcept;
  static Digest initSha384() noexcept;
  static Digest initSha512() noexcept;
  static Digest initSha512_256() noexcept;
  static Digest initSha3_256() noexcept;

  Digest& update(std::span<const uint8_t> data) noexcept;
  Digest& update(const void* data, size_t count) noexcept;

  bool ok() const noexcept {
    return ok_;
  }

  bool finish(std::span<uint8_t> md, uint32_t* size) noexcept;

  template <size_t N>
  std::optional<std::array<uint8_t, N>> finish() noexcept {
    std::array<uint8_t, N> out{};
    uint32_t size = 0;
    if (!finish(out, &size) || size != N) {
      return std::nullopt;
    }
    return out;
  }

  EvpMdCtx& ctx() noexcept {
    return ctx_;
  }

 private:
  EvpMdCtx ctx_;
  bool ok_;
};

} // namespace meta_crypto::osslpp
