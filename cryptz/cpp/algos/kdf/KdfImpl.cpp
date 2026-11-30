// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/algos/kdf/KdfImpl.h"

#include <array>
#include <cstdint>
#include <memory>
#include <span>
#include <variant>

#include "xsec_crypto/cryptz/cpp/algos/aead/AeadAlgo.h"
#include "xsec_crypto/cryptz/cpp/algos/aead/aes256gcm/Aes256Gcm.h"
#include "xsec_crypto/cryptz/cpp/algos/kdf/Kdf.h"
#include "xsec_crypto/cryptz/cpp/algos/kdf/KdfAlgo.h"
#include "xsec_crypto/cryptz/cpp/algos/kdf/expander/HkdfSha256.h"
#include "xsec_crypto/cryptz/cpp/algos/kdf/expander/KdfExpander.h"
#include "xsec_crypto/cryptz/cpp/algos/mac/MacAlgo.h"
#include "xsec_crypto/cryptz/cpp/algos/mac/hmac-sha256/HmacSha256.h"
#include "xsec_crypto/cryptz/cpp/memory/SecureBytes.h"

namespace cryptz::algos::kdf {

namespace {

class HkdfSha256Kdf final : public Kdf {
 public:
  HkdfSha256Kdf(
      std::unique_ptr<KdfExpander> expander,
      std::variant<aead::AeadAlgo, mac::MacAlgo> dstAlgo)
      : expander_(std::move(expander)), dstAlgo_(dstAlgo) {}

  [[nodiscard]] std::unique_ptr<Kdf> deriveKdf(
      std::span<const std::uint8_t> info) const noexcept override {
    const auto keyLen = getKeyLength(KdfAlgo::HKDF_SHA256);
    memory::SecureBytes derivedKey(keyLen);

    std::array<std::uint8_t, 1> prefix = {0x01};
    std::array<std::span<const std::uint8_t>, 2> infoParts = {
        std::span<const std::uint8_t>(prefix),
        info,
    };

    if (!expander_->expand(infoParts, derivedKey)) {
      return nullptr;
    }

    auto newExpander = hkdfsha256::makeExpander(derivedKey);
    if (!newExpander) {
      return nullptr;
    }

    return std::make_unique<HkdfSha256Kdf>(std::move(newExpander), dstAlgo_);
  }

  [[nodiscard]] std::unique_ptr<aead::Aead> deriveAead(
      std::span<const std::uint8_t> info) const noexcept override {
    if (!std::holds_alternative<aead::AeadAlgo>(dstAlgo_)) {
      return nullptr;
    }

    const auto algo = std::get<aead::AeadAlgo>(dstAlgo_);
    const auto keyLen = aead::getKeyLength(algo);
    memory::SecureBytes derivedKey(keyLen);

    std::array<std::uint8_t, 1> prefix = {0x02};
    std::array<std::span<const std::uint8_t>, 2> infoParts = {
        std::span<const std::uint8_t>(prefix),
        info,
    };

    if (!expander_->expand(infoParts, derivedKey)) {
      return nullptr;
    }

    switch (algo) {
      case aead::AeadAlgo::AES_256_GCM:
        return aead::aes256gcm::make(derivedKey);
      default:
        return nullptr;
    }
  }

  [[nodiscard]] std::unique_ptr<mac::Mac> deriveMac(
      std::span<const std::uint8_t> info) const noexcept override {
    if (!std::holds_alternative<mac::MacAlgo>(dstAlgo_)) {
      return nullptr;
    }

    const auto algo = std::get<mac::MacAlgo>(dstAlgo_);
    const auto keyLen = mac::getKeyLength(algo);
    memory::SecureBytes derivedKey(keyLen);

    std::array<std::uint8_t, 1> prefix = {0x03};
    std::array<std::span<const std::uint8_t>, 2> infoParts = {
        std::span<const std::uint8_t>(prefix),
        info,
    };

    if (!expander_->expand(infoParts, derivedKey)) {
      return nullptr;
    }

    switch (algo) {
      case mac::MacAlgo::HMAC_SHA256:
        return mac::hmac_sha256::make(derivedKey);
      default:
        return nullptr;
    }
  }

 private:
  std::unique_ptr<KdfExpander> expander_;
  std::variant<aead::AeadAlgo, mac::MacAlgo> dstAlgo_;
};

} // namespace

auto makeHkdfSha256(
    std::span<const std::uint8_t> key,
    std::variant<aead::AeadAlgo, mac::MacAlgo> dstAlgo) noexcept
    -> std::unique_ptr<Kdf> {
  auto expander = hkdfsha256::makeExpander(key);
  if (!expander) {
    return nullptr;
  }

  return std::make_unique<HkdfSha256Kdf>(std::move(expander), dstAlgo);
}

} // namespace cryptz::algos::kdf
