// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/algos/mac/hmac-sha256/HmacSha256.h"

#include "xsec_crypto/cryptz/cpp/algos/ImplConfig.h"
#include "xsec_crypto/cryptz/cpp/memory/SecureBox.h"
#include "xsec_crypto/haberdashery/bindings/cpp20/mac/hmacsha256_broadwell.h"
#include "xsec_crypto/haberdashery/bindings/cpp20/mac/hmacsha256_skylakex.h"

#if __has_include( \
    "xsec_crypto/haberdashery/bindings/cpp20/mac/hmacsha256_software.h")
#define CRYPTZ_HAS_HMACSHA256_SOFTWARE 1
#include "xsec_crypto/haberdashery/bindings/cpp20/mac/hmacsha256_software.h"
#else
#define CRYPTZ_HAS_HMACSHA256_SOFTWARE 0
#endif

namespace cryptz::algos::mac::hmac_sha256 {

namespace {

constexpr std::size_t kKeySize = 32;
constexpr std::size_t kTagSize = 32;

enum class Impl {
  kSkylakex,
  kBroadwell,
  kSoftware,
};

Impl detectImpl() noexcept {
  if (maxImplTier() >= LinuxX86ImplTier::kSkylakex &&
      haberdashery::skylakex::HmacSha256::isSupported()) {
    return Impl::kSkylakex;
  }
  if (haberdashery::broadwell::HmacSha256::isSupported()) {
    return Impl::kBroadwell;
  }
  return Impl::kSoftware;
}

Impl getImpl() noexcept {
  static const Impl impl = detectImpl();
  return impl;
}

template <class T>
class HmacSha256Impl final : public Mac {
 public:
  explicit HmacSha256Impl(memory::SecureBox<T> inner)
      : inner_(std::move(inner)) {}

  [[nodiscard]] bool mac(
      std::span<const std::uint8_t> message,
      std::span<std::uint8_t> tag) const noexcept override {
    if (tag.size() != kTagSize) {
      return false;
    }

    return inner_->sign(message, tag);
  }

  [[nodiscard]] bool isValidMac(
      std::span<const std::uint8_t> message,
      std::span<const std::uint8_t> tag) const noexcept override {
    if (tag.size() != kTagSize) {
      return false;
    }

    return inner_->verify(message, tag);
  }

  [[nodiscard]] std::size_t tagSize() const noexcept override {
    return kTagSize;
  }

 private:
  memory::SecureBox<T> inner_;
};

template <class T>
std::unique_ptr<Mac> makeImpl(std::span<const std::uint8_t> key) {
  memory::SecureBox<T> box;
  if (!box->init(key)) {
    return nullptr;
  }
  return std::make_unique<HmacSha256Impl<T>>(std::move(box));
}

} // namespace

auto make(std::span<const std::uint8_t> key) noexcept -> std::unique_ptr<Mac> {
  if (key.size() != kKeySize) {
    return nullptr;
  }

  auto impl = getImpl();

  try {
    switch (impl) {
      case Impl::kSkylakex:
        return makeImpl<haberdashery::skylakex::HmacSha256>(key);
      case Impl::kBroadwell:
        return makeImpl<haberdashery::broadwell::HmacSha256>(key);
      case Impl::kSoftware:
#if CRYPTZ_HAS_HMACSHA256_SOFTWARE
        return makeImpl<haberdashery::software::HmacSha256>(key);
#else
        return nullptr;
#endif
    }
  } catch (...) {
    return nullptr;
  }

  return nullptr;
}

} // namespace cryptz::algos::mac::hmac_sha256
