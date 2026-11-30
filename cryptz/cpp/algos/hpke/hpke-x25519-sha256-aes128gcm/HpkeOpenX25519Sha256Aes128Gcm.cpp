// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/algos/hpke/hpke-x25519-sha256-aes128gcm/HpkeOpenX25519Sha256Aes128Gcm.h"

#include "xsec_crypto/cryptz/cpp/memory/SecureBytes.h"
#include "xsec_crypto/cryptz/cpp/primitives/hpke/hpke-x25519-sha256-aes128gcm/HpkeX25519Sha256Aes128Gcm.h"

namespace cryptz::algos::hpke::x25519sha256aes128gcm {

namespace {

constexpr std::size_t kPrivateKeyLen = 32;
constexpr std::size_t kEncapsulatedKeySize = 32;
constexpr std::size_t kTagSize = 16;

class HpkeOpenImpl final : public HpkeOpen {
 public:
  HpkeOpenImpl(
      memory::SecureBytes receiverPrivateKey,
      std::unique_ptr<primitives::hpke::Hpke> primitive)
      : receiverPrivateKey_(std::move(receiverPrivateKey)),
        primitive_(std::move(primitive)) {}

  [[nodiscard]] bool singleShotOpenBase(
      std::span<const std::uint8_t> encapsulated,
      std::span<const std::uint8_t> info,
      std::span<const std::uint8_t> aad,
      std::span<const std::uint8_t> ciphertext,
      std::span<std::uint8_t> plaintext) const noexcept override {
    return primitive_->singleShotOpenBase(
        encapsulated, receiverPrivateKey_, info, aad, ciphertext, plaintext);
  }

  [[nodiscard]] std::size_t encapsulatedKeySize() const noexcept override {
    return kEncapsulatedKeySize;
  }

  [[nodiscard]] std::size_t tagSize() const noexcept override {
    return kTagSize;
  }

 private:
  memory::SecureBytes receiverPrivateKey_;
  std::unique_ptr<primitives::hpke::Hpke> primitive_;
};

} // namespace

auto makeOpen(std::span<const std::uint8_t> receiverPrivateKey) noexcept
    -> std::unique_ptr<HpkeOpen> {
  if (receiverPrivateKey.size() != kPrivateKeyLen) {
    return nullptr;
  }

  auto primitive = primitives::hpke::x25519sha256aes128gcm::make();
  if (!primitive) {
    return nullptr;
  }

  return std::make_unique<HpkeOpenImpl>(
      memory::SecureBytes(receiverPrivateKey.begin(), receiverPrivateKey.end()),
      std::move(primitive));
}

} // namespace cryptz::algos::hpke::x25519sha256aes128gcm
