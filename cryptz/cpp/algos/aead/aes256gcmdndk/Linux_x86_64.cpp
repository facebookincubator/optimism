// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/algos/aead/aes256gcmdndk/Aes256GcmDndk.h"

#include <algorithm>
#include <cstring>

#include "xsec_crypto/cryptz/cpp/algos/HaberdasheryC89.h"
#include "xsec_crypto/cryptz/cpp/algos/ImplConfig.h"
#include "xsec_crypto/cryptz/cpp/memory/SecureBox.h"
#include "xsec_crypto/haberdashery/bindings/c89/aead/aes256gcmdndkv2_broadwell.h"
#include "xsec_crypto/haberdashery/bindings/c89/aead/aes256gcmdndkv2_skylakex.h"

#if __has_include( \
    "xsec_crypto/haberdashery/bindings/cpp20/aead/aes256gcmdndkv2_software.h")
#define CRYPTZ_HAS_AES256GCMDNDKV2_SOFTWARE 1
#include "xsec_crypto/haberdashery/bindings/cpp20/aead/aes256gcmdndkv2_software.h"
#else
#define CRYPTZ_HAS_AES256GCMDNDKV2_SOFTWARE 0
#endif

namespace cryptz::algos::aead::aes256gcmdndk {

namespace {

using Skylakex = CRYPTZ_HABERDASHERY_C89_AEAD(aes256gcmdndkv2_skylakex);
using Broadwell = CRYPTZ_HABERDASHERY_C89_AEAD(aes256gcmdndkv2_broadwell);

constexpr std::size_t kKeySize = 32;
constexpr std::size_t kNonceSize = 24;
constexpr std::size_t kTagSize = 16;

enum class Impl {
  kSkylakex,
  kBroadwell,
  kSoftware,
};

Impl detectImpl() noexcept {
  if (maxImplTier() >= LinuxX86ImplTier::kSkylakex && Skylakex::isSupported()) {
    return Impl::kSkylakex;
  }
  if (Broadwell::isSupported()) {
    return Impl::kBroadwell;
  }
  return Impl::kSoftware;
}

Impl getImpl() noexcept {
  static const Impl impl = detectImpl();
  return impl;
}

template <class T>
class Aes256GcmDndk final : public Aead {
 public:
  explicit Aes256GcmDndk(memory::SecureBox<T> inner)
      : inner_(std::move(inner)) {}

  [[nodiscard]] bool encrypt(
      std::span<const std::uint8_t> nonce,
      std::span<const std::uint8_t> aad,
      std::span<const std::uint8_t> plaintext,
      std::span<std::uint8_t> ciphertext,
      std::span<std::uint8_t> tag) const noexcept override {
    if (nonce.size() != kNonceSize) {
      return false;
    }
    if (tag.size() != kTagSize) {
      return false;
    }
    if (ciphertext.size() < plaintext.size()) {
      return false;
    }

    return inner_->encrypt(nonce, aad, plaintext, ciphertext, tag);
  }

  [[nodiscard]] bool decrypt(
      std::span<const std::uint8_t> nonce,
      std::span<const std::uint8_t> aad,
      std::span<const std::uint8_t> ciphertext,
      std::span<const std::uint8_t> tag,
      std::span<std::uint8_t> plaintext) const noexcept override {
    if (nonce.size() != kNonceSize) {
      return false;
    }
    if (tag.size() != kTagSize) {
      return false;
    }
    if (plaintext.size() < ciphertext.size()) {
      return false;
    }

    bool ok = inner_->decrypt(nonce, aad, ciphertext, tag, plaintext);

    if (!ok) {
      std::fill(plaintext.begin(), plaintext.end(), std::uint8_t{0});
      return false;
    }

    return true;
  }

  [[nodiscard]] std::size_t nonceSize() const noexcept override {
    return kNonceSize;
  }

  [[nodiscard]] std::size_t tagSize() const noexcept override {
    return kTagSize;
  }

 private:
  memory::SecureBox<T> inner_;
};

template <class T>
std::unique_ptr<Aead> makeImpl(std::span<const std::uint8_t> key) {
  memory::SecureBox<T> box;
  if (!box->init(key)) {
    return nullptr;
  }
  return std::make_unique<Aes256GcmDndk<T>>(std::move(box));
}

} // namespace

auto make(std::span<const std::uint8_t> key) noexcept -> std::unique_ptr<Aead> {
  if (key.size() != kKeySize) {
    return nullptr;
  }

  auto impl = getImpl();

  try {
    switch (impl) {
      case Impl::kSkylakex:
        return makeImpl<Skylakex>(key);
      case Impl::kBroadwell:
        return makeImpl<Broadwell>(key);
      case Impl::kSoftware:
#if CRYPTZ_HAS_AES256GCMDNDKV2_SOFTWARE
        return makeImpl<haberdashery::software::Aes256Gcmdndkv2>(key);
#else
        return nullptr;
#endif
    }
  } catch (...) {
    return nullptr;
  }

  return nullptr;
}

} // namespace cryptz::algos::aead::aes256gcmdndk
