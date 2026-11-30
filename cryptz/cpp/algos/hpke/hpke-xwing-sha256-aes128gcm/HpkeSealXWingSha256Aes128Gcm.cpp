// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/algos/hpke/hpke-xwing-sha256-aes128gcm/HpkeSealXWingSha256Aes128Gcm.h"

#include <vector>

#include "xsec_crypto/cryptz/cpp/primitives/hpke/hpke-xwing-sha256-aes128gcm/HpkeXWingSha256Aes128Gcm.h"
#include "xsec_crypto/cryptz/cpp/primitives/kem/xwing/XWing.h"

namespace cryptz::algos::hpke::xwingsha256aes128gcm {

namespace {

constexpr std::size_t kPublicKeyLen = primitives::kem::xwing::kPublicKeySize;
constexpr std::size_t kEncapsulatedKeySize =
    primitives::kem::xwing::kCiphertextSize;
constexpr std::size_t kTagSize = 16;

class HpkeSealImpl final : public HpkeSeal {
 public:
  HpkeSealImpl(
      std::vector<std::uint8_t> receiverPublicKey,
      std::unique_ptr<primitives::hpke::Hpke> primitive)
      : receiverPublicKey_(std::move(receiverPublicKey)),
        primitive_(std::move(primitive)) {}

  [[nodiscard]] bool singleShotSealBase(
      std::span<const std::uint8_t> info,
      std::span<const std::uint8_t> aad,
      std::span<const std::uint8_t> plaintext,
      std::span<std::uint8_t> encapsulated,
      std::span<std::uint8_t> ciphertext) const noexcept override {
    return primitive_->singleShotSealBase(
        receiverPublicKey_, info, aad, plaintext, encapsulated, ciphertext);
  }

  [[nodiscard]] std::size_t encapsulatedKeySize() const noexcept override {
    return kEncapsulatedKeySize;
  }

  [[nodiscard]] std::size_t tagSize() const noexcept override {
    return kTagSize;
  }

 private:
  std::vector<std::uint8_t> receiverPublicKey_;
  std::unique_ptr<primitives::hpke::Hpke> primitive_;
};

} // namespace

auto makeSeal(std::span<const std::uint8_t> receiverPublicKey) noexcept
    -> std::unique_ptr<HpkeSeal> {
  if (receiverPublicKey.size() != kPublicKeyLen) {
    return nullptr;
  }

  auto primitive = primitives::hpke::xwingsha256aes128gcm::make();
  if (!primitive) {
    return nullptr;
  }

  return std::make_unique<HpkeSealImpl>(
      std::vector<std::uint8_t>(
          receiverPublicKey.begin(), receiverPublicKey.end()),
      std::move(primitive));
}

} // namespace cryptz::algos::hpke::xwingsha256aes128gcm
