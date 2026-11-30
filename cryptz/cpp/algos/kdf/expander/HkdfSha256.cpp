// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/algos/kdf/expander/HkdfSha256.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <span>

#include "xsec_crypto/cryptz/cpp/algos/mac/hmac-sha256/HmacSha256.h"
#include "xsec_crypto/cryptz/cpp/memory/CryptoBox.h"
#include "xsec_crypto/cryptz/cpp/memory/SecureBytes.h"

namespace cryptz::algos::kdf::hkdfsha256 {

namespace {

constexpr std::size_t kHashLen = 32;
constexpr std::size_t kMaxOkmLen = 255 * kHashLen; // 8160

class HkdfSha256Expander final : public KdfExpander {
 public:
  explicit HkdfSha256Expander(std::unique_ptr<algos::mac::Mac> mac)
      : mac_(std::move(mac)) {}

  [[nodiscard]] bool expand(
      std::span<std::span<const std::uint8_t>> info,
      std::span<std::uint8_t> out) const noexcept override {
    const std::size_t length = out.size();

    if (length == 0) {
      return true;
    }

    if (length > kMaxOkmLen) {
      return false;
    }

    // N = ceil(length / kHashLen)
    const std::size_t n = (length + kHashLen - 1) / kHashLen;

    // Compute total info size for the message buffer.
    std::size_t infoLen = 0;
    for (const auto& part : info) {
      infoLen += part.size();
    }

    // message = T(i-1) || info || i
    // Max message size: kHashLen + infoLen + 1
    // SecureBytes: message carries T(i-1) key material for i > 1.
    memory::SecureBytes message;
    message.reserve(kHashLen + infoLen + 1);

    // T(i-1) and T(i) blocks use CryptoBox for automatic zeroing.
    memory::CryptoBox<std::array<std::uint8_t, kHashLen>> tPrev{};
    memory::CryptoBox<std::array<std::uint8_t, kHashLen>> tCurr{};

    std::size_t offset = 0;
    for (std::size_t i = 1; i <= n; ++i) {
      message.clear();

      // T(i-1) — empty for i == 1
      if (i > 1) {
        message.insert(message.end(), tPrev->begin(), tPrev->end());
      }

      // info
      for (const auto& part : info) {
        message.insert(message.end(), part.begin(), part.end());
      }

      // counter byte (i)
      message.push_back(static_cast<std::uint8_t>(i));

      if (!mac_->mac(message, *tCurr)) {
        return false;
      }

      // Copy to output, possibly truncating the last block.
      const std::size_t toWrite = std::min(kHashLen, length - offset);
      std::memcpy(out.data() + offset, tCurr->data(), toWrite);
      offset += toWrite;

      *tPrev = *tCurr;
    }

    return true;
  }

 private:
  std::unique_ptr<algos::mac::Mac> mac_;
};

} // namespace

auto makeExpander(std::span<const std::uint8_t> prk) noexcept
    -> std::unique_ptr<KdfExpander> {
  if (prk.size() != kHashLen) {
    return nullptr;
  }

  auto mac = algos::mac::hmac_sha256::make(prk);
  if (!mac) {
    return nullptr;
  }

  return std::make_unique<HkdfSha256Expander>(std::move(mac));
}

} // namespace cryptz::algos::kdf::hkdfsha256
