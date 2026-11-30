// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/algos/ecdh/p256/EcdhP256.h"

#include <array>

#include "xsec_crypto/cryptz/cpp/memory/SecureBytes.h"
#include "xsec_crypto/cryptz/cpp/primitives/ecdh/p256/P256.h"

namespace cryptz::algos::ecdh::p256 {

namespace {

constexpr std::size_t kPrivateKeySize = 32;
constexpr std::size_t kPublicKeySize = 65;
constexpr std::size_t kSharedSecretSize = 32;

class EcdhP256Impl final : public Ecdh {
 public:
  EcdhP256Impl(
      memory::SecureBytes privateKey,
      std::unique_ptr<primitives::ecdh::Ecdh> primitive)
      : privateKey_(std::move(privateKey)), primitive_(std::move(primitive)) {}

  [[nodiscard]] bool computeSharedSecret(
      std::span<const std::uint8_t> peerPublicKey,
      std::span<std::uint8_t> sharedSecret) const noexcept override {
    return primitive_->dh(privateKey_, peerPublicKey, sharedSecret);
  }

  [[nodiscard]] std::size_t publicKeySize() const noexcept override {
    return kPublicKeySize;
  }

  [[nodiscard]] std::size_t sharedSecretSize() const noexcept override {
    return kSharedSecretSize;
  }

 private:
  memory::SecureBytes privateKey_;
  std::unique_ptr<primitives::ecdh::Ecdh> primitive_;
};

} // namespace

auto make(std::span<const std::uint8_t> privateKey) noexcept
    -> std::unique_ptr<Ecdh> {
  if (privateKey.size() != kPrivateKeySize) {
    return nullptr;
  }

  auto primitive = primitives::ecdh::p256::make();
  if (!primitive) {
    return nullptr;
  }

  // P-256 rejects scalars outside [1, n-1], so derive the public
  // point here to run the primitive's range check up front.
  std::array<std::uint8_t, kPublicKeySize> scratch{};
  if (!primitive->publicFromPrivate(privateKey, scratch)) {
    return nullptr;
  }

  return std::make_unique<EcdhP256Impl>(
      memory::SecureBytes(privateKey.begin(), privateKey.end()),
      std::move(primitive));
}

} // namespace cryptz::algos::ecdh::p256
